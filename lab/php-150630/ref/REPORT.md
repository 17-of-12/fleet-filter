# PHP 2026-12 两个 Critical 漏洞补丁分析与利用链复现

公告与修复：

| 公告 | CVE | 严重性 | 修复版本 | 补丁 commit |
|---|---|---|---|---|
| GHSA-q3c8-9r63-7m6r | CVE-2026-150630 | Critical 9.2 (CWE-416) | 8.2.37 / 8.3.38 / 8.4.29 / 8.5.14 / 8.6.1 | `2076c0dee` "Fix GHSA-q3c8-9r63-7m6r: stop Apache request after include bailout" |
| GHSA-72xx-jh52-448m | CVE-2026-150691 | Critical 9.2 (CWE-459 / CWE-825) | 同上 | `b42ebd74d` "JIT: Fix state left by killed processes (#25842)" |

本目录包含完整的本地 Docker 复现环境（PHP 8.4.28 漏洞版 / 8.4.29 修复版，arm64 Linux）。

---

## 一、GHSA-q3c8-9r63-7m6r — mod_php virtual()/SSI include bailout UAF

### 1. 补丁分析（commit `2076c0dee`）

涉及文件：

- `sapi/apache2handler/php_apache.h`
- `sapi/apache2handler/php_functions.c`（`virtual()`）
- `sapi/apache2handler/sapi_apache2.c`（`php_handler` / 输出过滤器）

核心机制：

1. `virtual()`（以及 mod_include 的 SSI `<!--#include virtual=... -->`）通过 `ap_run_sub_req()` 在**当前 Apache 请求进程内**执行一个 PHP 子请求。
2. 该子请求在 `php_handler()` 中因为 `parent_req != NULL`，不会新建 PHP 请求上下文，而是调用：
   `zend_execute_scripts(ZEND_INCLUDE, NULL, 1, &zfd)`，与宿主 PHP 脚本共享同一个 `EG` / VM 栈 / 符号表。
3. 具体共享方式：`zend_execute()` 对 include 的顶层 op_array 调用
   - `zend_rebuild_symbol_table()`：把宿主函数（例如 `render()`）的 CV 符号表重建出来，符号表项为指向宿主 CV 槽的 `IS_INDIRECT`；
   - `zend_attach_symbol_table()`：把**被 include 脚本的 CV 槽**变成符号表项新的 `IS_INDIRECT` 目标，把宿主 CV 的值搬进 include 的 CV 槽。
4. 正常情况下，include 顶层 op_array 的 `ZEND_VM_RETURN` 会走 `zend_detach_symbol_table()` + 重新 `zend_attach_symbol_table()`，把 include 变量值回写到宿主 CV；然后释放调用帧，恢复 `EG(current_execute_data)` / `EG(vm_stack_top)`。
5. 但当被 include 的脚本**bailout**（`trigger_error(..., E_USER_ERROR)` 产生的致命错误、执行超时、或客户端断开且 `ignore_user_abort=0` 时输出触发的 `zend_bailout()`）时，`longjmp` 直接跳到内层 `php_handler()` 的 `zend_first_try`：
   - 跳过 `ZEND_VM_RETURN` 的 detach/reattach；
   - 跳过 `zend_vm_stack_free_call_frame()`，子请求帧残留在 VM 栈上，`EG(vm_stack_top)` / `EG(current_execute_data)` 未恢复；
   - 内层 `php_handler()` 仍执行 `ctx->r = parent_req; return OK;`，于是 `ap_run_sub_req()` 返回 0，`virtual()` 返回 `TRUE`，宿主脚本**继续执行**。
6. 此时宿主函数 CV 槽里仍是指向旧值的 zval，但该值的真实所有者是 include 帧的 CV 槽，而 include 已经改写了它并释放了原值 → **UAF / 悬垂 CV** + 悬垂 VM 栈槽。

补丁要点：

- `php_struct` 增加 `bool bailout`；新增 `php_apache_request_interrupted()` 和 `php_apache_resume_bailout()`。
- `php_handler()` 子请求的 `zend_catch` 分支：
  - 若 `parent_req && EG(vm_stack_top) != vm_stack_top`（include 未正常 unwind）→ `ctx->bailout = true`；
  - 否则（`exit`、未捕获异常、超 `memory_limit` 等正常 unwind 的情况）恢复 `EG(current_execute_data)` 并允许宿主继续。
- `virtual()` 在 `ap_run_sub_req()` 返回后调用 `php_apache_resume_bailout(ctx)`，在 Apache 完成子请求处理之后才在宿主上下文重新 `zend_bailout()`，从而终止整个请求，不再继续执行宿主脚本。
- 同一修复系列还包含对嵌套 PHP 请求的延后处理、response/error 过滤器和连接断开路径的修正，防止异常状态下继续输出或重入。

新增的回归测试直接给出触发模型：`virtual-fatal-error.phpt`、`virtual-fatal-variables.phpt`、`include-ssi-fatal-error.phpt`、`include-ssi-compile-error.phpt`。

### 2. 利用链（已在 8.4.28 上验证 RCE）

受控应用侧（`exp/bug1_q3c8/app/index.php`，对应公告所说的“suitable application behavior”）：

```php
class Box { public $data; }
function render() {
    $text = str_repeat('V', 24);
    virtual('/fatal.php');        // fatal.php: $text = null; trigger_error('fatal', E_USER_ERROR);
    $replacement = new Box;
    $replacement->data = 42;
    // 之后应用继续使用残留的 $text / $replacement
}
```

漏洞触发后的引擎状态：

1. `str_repeat('V', 24)` 生成 `zend_string`，分配大小 `24(header)+24+1=49` → Zend MM 56 字节 size class。
2. `fatal.php` 通过共享符号表执行 `$text = null`，释放该 `zend_string`；随后 `E_USER_ERROR` bailout，导致 detach/reattach 被跳过。
3. `render()` 的 CV `$text` 仍是指向已释放字符串的 `IS_STRING` zval。
4. 宿主继续执行 `$replacement = new Box;`：`Box` 只有一个属性，`zend_object` 分配大小同样是 56 字节，**精确回收**刚才释放的 `zend_string` 内存块。
5. 此时用“字符串语义”访问 `$text`，实际解释的是 `zend_object` 布局：

   | `zend_string` 偏移 | 实际内容（Box） |
   |---|---|
   | `+0` gc | `zend_refcounted_h` |
   | `+8` h | handle + extra_flags |
   | `+16` len | **`Box->ce` 指针**（巨大值） |
   | `+24` val | **`Box->handlers`（`std_object_handlers`）**、`properties`、`properties_table` |

   因为 `ZSTR_LEN` 变成了一个巨大的堆指针值，字符串越界检查完全失效：
   - `strlen($text)` → 泄露 `Box->ce`；
   - `substr($text, $i, $n)` / `$text[$i]` → 从 `Box+24` 开始的任意前向 OOB 读；
   - `$text[$i] = $c` → 从 `Box+24` 开始的任意前向 OOB 写（`Box` 的 gc refcount 为 1，不会触发字符串分离复制）。

利用步骤（`exp/bug1_q3c8/exploit.py`）：

1. **Request 1（泄露堆/模块基址）**：`strlen($text)` 得到 `Box->ce`；`substr($text,0,56)` 起始 8 字节即 `std_object_handlers`。
   - `libphp_base = std_object_handlers - 0x5deb08`；
   - 对该固定应用/构建/固定请求体长度（`N=1024`），`Box = ce + 0x5c0c8`（多次重启、多 worker 实测稳定，属于公告所说的 "knowledge of the deployed binaries"）。
2. **Request 2（泄露 libc）**：通过 `$text` 的 OOB 读读取 libphp GOT 中的 `free@GLIBC_2.17`（偏移 `0x5e2fb8`）：
   - `libc_base = free_ptr - 0x980e0`，`system = libc_base + 0x492c0`（Debian trixie aarch64 libc）。
3. **Request 3（伪造对象并劫持控制流）**：
   - 在 libphp `.bss` 中未使用的 `m_sbox` 区域（`libphp_base + 0x5f6000`，可写，本流程不会访问）布置：
     - `A`：伪 `zend_object`，前若干字节直接放 shell 命令字符串；`A+24` 放伪 handlers 表地址 `H`；
     - `H`：伪 `zend_object_handlers`，在 `cast_object` 字段（偏移 `0x88`）写入 `system`。
   - 用 OOB 写把 `Box->properties_table[0]`（`Box+40`）zval 改为 `IS_OBJECT`，`value.obj = A`。
   - 触发 `(string)$replacement->data`：
     `FETCH_OBJ_R` 取得该 zval → `ZEND_CAST(IS_STRING)` → `zval_get_string_func()` → `Z_OBJ_HT_P(op)->cast_object(A, &tmp, IS_STRING)` → 实际调用 `system(A)`，执行伪对象头部存放的命令。
   - 该路径在 call 之前没有净 refcount 变化，命令字符串保持原样（已实测）。
4. 执行后 PHP 可能因伪造对象/返回值崩溃并断开连接，但系统命令已经执行。

验证结果：

- PHP 8.4.28：`exploit.py ... 'cp /etc/passwd /tmp/p'` 成功，容器内 `/tmp/p` 首行为 `root:x:0:0:root:/root:/bin/bash`；`id>/tmp/pwned` 亦得到 `uid=33(www-data)...`。
- PHP 8.4.29：在 `virtual()` 处被 `php_apache_resume_bailout()` 终止，请求无输出、利用不成功。

注意：这是公告明确说明的“controlled application”利用链，依赖应用在 `virtual()` 之后对残留变量/对象的具体使用方式；不是对所有 `virtual()` 应用的通用 exploit。

---

## 二、GHSA-72xx-jh52-448m — OPcache JIT stale func_info

### 1. 补丁分析（commit `b42ebd74d`）

涉及文件：`ext/opcache/jit/zend_jit.c`、`ext/opcache/ZendAccelerator.h`（以及同提交中的 JIT counter 修复）。

根因：

- 每个缓存 op_array 有一个 `zend_func_info` 结构保存在 **OPcache 共享内存**中（`ZEND_FUNC_INFO(op_array)`，JIT 通过 op_array extension 挂接）。
- 运行期 JIT 编译（函数 JIT 的 first-exec/profile/hot-counter，以及 tracing JIT 的每个被 trace 进入的函数）会把这个共享结构填满**当前进程私有 arena 的指针**：
  - `zend_ssa`：`cfg.blocks`、`cfg.map`、`ssa.blocks`、`ssa.ops`、`ssa.vars`、`ssa.var_info`；
  - SSA 类型信息、`caller_info` / `callee_info` 链表、`call_map`、`return_info`。
- 正常编译结束后 `zend_jit_cleanup_func_info()` 清零这些字段。但如果编译进程在中间被杀死（SIGKILL / OOM killer / 线程化服务器中其他线程崩溃导致整个进程退出 / FPM `request_terminate_timeout` 的 SIGTERM 等），共享结构会保留指向**已死进程 arena** 的指针。
- 旧版本（< 8.2.35 / 8.3.36 / 8.4.27 / 8.5.12）中，请求在编译期间超过 `memory_limit` 导致的 bailout 也能留下同样的状态。

其它进程/新 worker 共享同一个 OPcache SHM，会把这些陈旧数据当真：

- Tracing JIT：`zend_jit_trace_build_tssa()` 在 `ZEND_JIT_TRACE_ENTER` / `ZEND_JIT_TRACE_BACK` 处检查 `ssa->cfg.blocks_count`，非 0 即认为“已经分析过”，跳过 `zend_jit_trace_build_ssa()`，直接复用陈旧的 `cfg.blocks` / `vars` / `var_info` 等指针。
- Function JIT：`zend_jit_collect_calls()` 把新 call info 头插到陈旧 `callee_info` 链上，随后 `zend_build_call_map()` 遍历 `next_callee` 就解引用到无效指针。
- 类型推断读取陈旧的 `return_info` / `ssa.var_info`，生成的机器码按错误类型操作值（例如把字符串当长整型/指针）。

补丁要点：

- `ZCSG(jit_dirty_func_infos)` 指向共享内存中的 `zend_jit_func_info_list`：`count` + `zend_func_info *func_info[ZEND_JIT_TRACE_MAX_FUNCS]`。
- `zend_jit_record_dirty_func_info()`：在**写入之前**用 release fence 记录当前编译 fn_info，保证被杀死后下一次编译能知道要清理谁。
- `zend_jit_reset_dirty_func_infos()`：遍历列表，对每个 `func_info` 调用 `zend_jit_reset_func_info()`（`num=0`、保留 JIT 触发/JITED flag、`memset` 从 `ssa` 到结构末尾，清掉所有进程私有指针），然后 `count=0`。
- `zend_real_jit_func()` 开头调用 reset；运行期触发（FIRST_EXEC / PROF_REQUEST / HOT_COUNTERS）时记录 `func_info`。
- `zend_jit_script()` 和 `zend_jit_restart()` 也调用 reset（preload 函数在 restart 后仍存活）。
- `zend_jit_cleanup_func_info()`：运行期触发时只调用 `zend_jit_reset_dirty_func_infos()` 返回，不再递归清理 callee（旧逻辑还会错误清掉别的 worker 刚编译好的 callee 的 `ZEND_FUNC_JITED`）。
- `zend_jit_startup()`：初次分配共享列表；OPcache restart reattach 时从 `ZCSG` 取回。

### 2. 复现结果（已在本机 Docker + gdb 验证）

环境：PHP 8.4.28，`--enable-fpm --enable-opcache`，`opcache.jit=tracing`、`opcache.jit_buffer_size=64M`、`opcache.jit_hot_loop=1`，`pm=static`、`pm.max_children=1`，php-fpm 以 `-R` 运行（便于 gdb attach）。

触发应用 `exp/bug2_jit/app/j2.php`：

```php
function victim($x) { $a = $x * 3; return $a + 1; }
function root($n) {
    $s = 0;
    for ($i = 0; $i < $n; $i++) { $s = victim($i); }
    return $s;
}
echo root(20000), "\n";
```

确定性触发（`scripts/repro_bug2.sh`，gdb 命令在 `exp/bug2_jit/gdb/`）：

1. gdb attach 到 worker，在 `zend_jit_op_array_analyze2` 下断点。
2. 发送第一个请求；命中顺序：
   - HIT 1：`name=r`（root）`blocks=6`
   - HIT 2：`name=v`（victim）`blocks=2`
3. 在第 2 次命中处（`analyze1` 已把 CFG/SSA 写入共享 `func_info`，`analyze2` 尚未完成、cleanup 未执行）直接 `signal SIGKILL`。
4. FPM master 拉起新 worker；共享内存中的 `func_info` 仍保留 `blocks_count=2`（gdb 在新 worker 中读取同一 ssa 地址确认）。
5. 发送第二个请求：root 的 trace 作为 root 被重新 `build_ssa`（会清零重建 root 自己的 func_info），随后 trace `ENTER` 进入 victim；检查到陈旧的 `ssa->cfg.blocks_count == 2` 非 0，跳过重建，复用陈旧 SSA 指针。
6. 崩溃（gdb backtrace 实录）：

```
#0 zend_ssa_is_last_use (op_array=...8728, ssa=...8d08, var=3, use=2)
     at ext/opcache/jit/zend_jit.c:127
#1 zend_jit_trace_use_var (...) at ext/opcache/jit/zend_jit_trace.c:2815
#2 zend_jit_trace_allocate_registers (...) at zend_jit_trace.c:2948
#3 zend_jit_trace (...) at zend_jit_trace.c:4153
#4 zend_jit_compile_root_trace (...) at zend_jit_trace.c:7492
```

   被杀死 worker 的陈旧指针（`ssa->cfg.blocks=0xf8f89a805180`、`ssa->vars=0xf8f89a8052a8` 等）在新 worker 中**恰好仍映射在 `[anon:zend_alloc]` 区域**（同一 fork 布局/同一虚拟地址被新 worker 重新分配），但内容已经变成新 worker 的其他数据 → `use_chain` 等字段被当成有效指针/索引，最终 SIGSEGV。
   php-fpm 日志：`child 33 exited on signal 11 (SIGSEGV)`，master 再次拉起替换 worker。

### 3. 从崩溃到 RCE 的利用链（理论分析）

公告本身只演示到：地址泄露、读取应用不输出的值、让 worker 跳转到攻击者指定地址；**未演示命令执行**。结合本复现可把链条总结为：

1. **前提**：JIT 开启 + 多进程共享 OPcache；需要让某个进程在编译期间死亡。
   - 线程化 Apache（worker/event MPM + ZTS mod_php）：攻击者用任意一个可触发的崩溃导致整个进程退出，此时同进程内可能正有另一个线程处于 JIT 编译；
   - PHP-FPM：设置 `request_terminate_timeout`（默认未设）后由 SIGTERM 杀 worker，或 OOM killer；攻击者无法精确选时刻，只能刷请求/等待；
   - 旧版可直接在编译期间触发 `memory_limit` bailout。
2. **陈旧对象**：被杀进程的 `func_info.ssa` 等仍留在 OPcache SHM 中。共享同一 OPcache 的新 worker 与死进程同源 fork、内存布局高度相似，陈旧 arena 指针往往落在新 worker 已映射的 `zend_alloc` / 请求内存上。
3. **类型混淆**：如果客户端请求数据（POST body / 字符串 / 数组等）被布局到这些陈旧指针所指向的新 worker 内存，则 JIT 的 SSCA/类型推断会读取攻击者可控的 `zend_ssa`（尤其 `var_info[].type` 等字段）。生成的 trace 机器码据此假定某个变量类型（例如把 `IS_STRING` 值当 `IS_LONG` 或对象指针），造成：
   - 指针/地址泄露（把 zval 的指针值当整数输出）；
   - 读取任意内存（伪造数组/字符串长度、指针）；
   - 写入/劫持控制流（错误类型下的内存拷贝、offset 写，进而篡改函数指针/对象 handler）。
4. **控制流**：公告记录的攻击者在 ASLR 开启下测好布局后实现了“让 worker 跳转到客户端选择的地址”（RIP 控制）。从 RIP 控制到完整 RCE 还需按目标 build 选择 gadget（或伪造 handler/函数指针调用 `system` 等），属于构建/布局相关的进一步工作；本次受控实验中我们验证到了上述 stale-SSA 崩溃点与任意复用分支，而公告也明确未演示命令执行，因此不宣称通用 RCE 已完成。

---

## 三、目录结构与复现方法

```
.
├── README.md
├── docs/
│   └── REPORT.md                  # 本文件
├── docker/
│   ├── phpbuild.Dockerfile        # 构建 PHP 的基础镜像
│   ├── modphp.Dockerfile          # Apache prefork + mod_php 运行时（bug1）
│   ├── fpm.Dockerfile             # PHP-FPM + opcache JIT 运行时（bug2）
│   └── config/
│       ├── modphp.ini
│       └── fpm/{php.ini,php-fpm.conf,php-fpm.d/www.conf}
├── exp/
│   ├── bug1_q3c8/
│   │   ├── app/{index.php,fatal.php}   # 受控 mod_php 应用（virtual() 后的利用原语）
│   │   └── exploit.py                   # GHSA-q3c8 完整 RCE exploit（请求 1..3）
│   └── bug2_jit/
│       ├── app/j2.php                   # JIT stale func_info 触发脚本
│       └── gdb/{kill_on_victim.cmd,kill_and_dump_ptrs.cmd,capture_crash.cmd}
├── scripts/
│   ├── fetch-php-src.sh           # 下载 PHP 8.4.28 / 8.4.29 源码到 build/
│   ├── build-php.sh               # 构建 mod_php（libphp.so + opcache.so）
│   ├── build-fpm.sh               # 构建 php-fpm（php-fpm + opcache.so）
│   ├── build-images.sh            # 一条命令构建全部镜像
│   ├── repro_bug1.sh              # 一键验证 bug1（8.4.28 RCE / 8.4.29 修复）
│   ├── repro_bug2.sh              # 一键复现 bug2（stale func_info -> SIGSEGV）
│   └── repro_bug2_bt.sh           # bug2 详细复现（打印陈旧 SSA 指针与崩溃栈）
└── build/                         # gitignored：PHP 源码与编译产物（由脚本生成）
```

已构建镜像（本机 Docker）：

- `phpbuild:8.4`（构建基础镜像）
- `phprt:8.4.28` / `phprt:8.4.29`（Apache prefork + libphp）
- `fpmrt:8.4`（PHP-FPM 8.4.28 + opcache JIT；也含 php CLI）

一键复现：

```bash
cd /Users/a2/Documents/mydemo/phpsrc
bash scripts/repro_bug1.sh
bash scripts/repro_bug2.sh
```

如需从头构建全部镜像（下载源码、编译 8.4.28/8.4.29 并构建运行时镜像）：

```bash
cd /Users/a2/Documents/mydemo/phpsrc
bash scripts/build-images.sh
# 强制重编译：REBUILD=1 bash scripts/build-images.sh
```

也可以分步执行：

```bash
bash scripts/fetch-php-src.sh
docker build -t phpbuild:8.4 -f docker/phpbuild.Dockerfile docker
docker run --rm -i -v "$PWD/build/src-8.4.28":/src:ro -v "$PWD/build/out28":/out phpbuild:8.4 bash < scripts/build-php.sh
docker run --rm -i -v "$PWD/build/src-8.4.29":/src:ro -v "$PWD/build/out29":/out phpbuild:8.4 bash < scripts/build-php.sh
docker run --rm -i -v "$PWD/build/src-8.4.28":/src:ro -v "$PWD/build/outfpm":/out phpbuild:8.4 bash < scripts/build-fpm.sh
docker build --build-arg PHP_SO=libphp28.so -t phprt:8.4.28 -f docker/modphp.Dockerfile .
docker build --build-arg PHP_SO=libphp29.so -t phprt:8.4.29 -f docker/modphp.Dockerfile .
docker build -t fpmrt:8.4 -f docker/fpm.Dockerfile .
```

依赖：Docker（arm64 Linux 容器；利用脚本中的偏移按本仓库 Debian trixie arm64 构建校准）、gdb、python3、curl。

---

## 四、结论与限制

- **GHSA-q3c8-9r63-7m6r**：根因是 subrequest include 通过共享符号表/VM 栈实现，bailout 绕过了 `ZEND_VM_RETURN` 的值回写与栈恢复；补丁通过延迟 bailout 至 Apache 返回后终结整个请求修复。在受控应用中已验证从 UAF、56 字节对象精确回收、任意前向读写、libphp/libc 泄露到伪造 `zend_object_handlers::cast_object = system` 的完整 RCE 链，且在 8.4.29 修复版上失效。其利用依赖具体应用在 `virtual()` 后的行为与部署二进制布局（公告亦如此说明）。
- **GHSA-72xx-jh52-448m**：根因是 JIT 把进程私有 arena 指针写入共享 `func_info`，进程在编译中被杀后残留；补丁用共享“脏列表”在每次编译前后清零。已用 gdb 精确杀死 worker 的方式在新 worker 中复现了共享内存中 `blocks_count=2` 的残留，第二个请求进入复用分支并在 `zend_ssa_is_last_use` 处 SIGSEGV；并结合公告说明了通过请求数据占据陈旧指针地址、伪造 SSA 类型导致地址泄露/内存读写/控制流劫持的利用路径。公告作者同样未演示到命令执行，完整 RCE 需要进一步的内存布局测量与类型混淆利用开发。
