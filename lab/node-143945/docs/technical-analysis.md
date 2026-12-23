# Technical analysis — CVE-2026-143945

Detailed notes reproduced on official Node.js builds (Linux x64):

- `v26.15.0` — V8 `14.6.202.34-node.58` (vulnerable)
- `v26.15.1` — V8 `14.6.202.34-node.59` (fixed)
- `v22.18.0` — V8 `12.4.254.21-node.27` (unaffected)

## 1. The bug in one paragraph

`JsonParser::ParseJsonValue()` is iterative. Each time it opens a `[` or `{` it
pushes a `JsonContinuation` onto `std::vector<JsonContinuation> cont_stack`. A
`JsonContinuation` owns a `HandleScope` (`src/json/json-parser.h`, member
`HandleScope scope;`), whose destructor frees a block from V8's handle scope
chain. On normal completion, an unwind loop pops the stack LIFO, so the scopes
tear down in the order they were created. On several **error** paths the parser
returns through the `EXPECT_RETURN_ON_ERROR` / `EXPECT_NEXT_RETURN_ON_ERROR`
macros, which are a bare `return ret;` — the unwind loop is skipped, so the
handle scopes are destroyed out of order and a still-referenced handle block is
released. That is the use-after-free; later heap activity reuses the freed block
and manifests as corruption.

## 2. The vulnerable source (v26.15.0)

`deps/v8/src/json/json-parser.cc`:

```cpp
#define EXPECT_RETURN_ON_ERROR(token, msg, ret) \
  if (V8_UNLIKELY(!Expect<token>(msg))) {       \
    return ret;                                 \
  }
#define EXPECT_NEXT_RETURN_ON_ERROR(token, msg, ret) \
  if (V8_UNLIKELY(!ExpectNext<token>(msg))) {        \
    return ret;                                      \
  }
```

The two continuations are pushed here:

```cpp
cont_stack.emplace_back(std::move(cont));
cont = JsonContinuation(isolate_, JsonContinuation::kArrayElement,
                        element_stack_.size());
```

and the normal path unwinds here:

```cpp
while (!cont_stack.empty()) {
  cont = std::move(cont_stack.back());
  cont_stack.pop_back();
}
return MaybeHandle<Object>();
```

The macro returns bypass that loop.

> Note: a common mis-reading is that the `RBRACK`/`EOS` case is the leak. In the
> v26.15.0 source that case *does* run the pop loop before returning. The leaking
> returns are the `EXPECT_*_RETURN_ON_ERROR` macro invocations on the deep error
> path. An earlier draft of the upstream write-up got this backwards.

## 3. The fix (v26.15.1)

The fix encapsulates the continuation stack and its teardown in a new
`JsonContinuations` class (RAII), so the handle scopes are always closed in LIFO
order on every return path, including the error paths:

```
+ class JsonContinuations {
+   explicit JsonContinuations(Isolate* isolate) : isolate_(isolate),
+       cont_(isolate, JsonContinuation::kReturn, 0) {}
+   ~JsonContinuations() { /* unwind stack_ LIFO, closing each HandleScope */ }
+   void New(JsonContinuation::Type type, size_t index);
+   JsonContinuation& current();
+   ...
+   std::vector<JsonContinuation> stack_;
+   JsonContinuation cont_;
+ };
```

Confirmation that the shipped 26.15.1 binary contains the patch: the fixed
binary contains the string/symbol `JsonContinuations` (found via `strings`); the
26.15.0 binary does not, and its source still shows the
`std::vector<JsonContinuation> cont_stack` form above.

## 4. Trigger, threshold, shape

- **Trigger shape:** `'[1,\n' × N + '1]'`. Tested at N = 10000.
- **Depth threshold (bisected):** clean at N = 7000, corrupt at N = 7200.
  (Some builds/manifestations differ slightly with stack size — see §6.)
- **Non-triggering shapes** (verified clean): `'[' × N`, `'[{' × N`,
  `'[1,' × N` (no newline). Only the `'[1,'`+newline form works.
- **Minimal reproducer:**

  ```js
  const t = '[1,\n'.repeat(10000) + '1]';
  try { JSON.parse(t); } catch (e) {}   // SyntaxError, caught
  t.split('\n');                         // returns a String, not an Array
  ```

## 5. Observable corruption

After the failing parse, `t.split('\n')` returns a **primitive String** where it
must return an Array:

```
typeof result       = "string"
Array.isArray       = false
result.length       = 3
result.valueOf()    = "\x00\x00\x00"   (charCodes [0,0,0])
result.constructor  = String
Object.getPrototypeOf(result) === String.prototype   (true)
```

Control: performing the same `split('\n')` **without** the `JSON.parse()` call
returns a correct `Array` of length N+1. So the parse — not the string, not the
size — is what corrupts state.

## 6. Crash behaviour and backtrace

Reusing the corrupted string in a way that touches the heap typically faults.
`gdb` on the local PoC against v26.15.0:

```
Thread 1 "node-MainThread" received signal SIGSEGV, Segmentation fault.
#0  v8::internal::Runtime_StringSplit(int, unsigned long*, v8::internal::Isolate*)
```

The fault is inside `Runtime_StringSplit`, i.e. the engine executing the
`split()` on corrupted internal state — consistent with a handle-block
use-after-free rather than stack exhaustion.

Observed exit statuses (all local, v26.15.0):

| Manifestation | Exit |
|---|---|
| SIGSEGV while executing `split()` | 139 |
| V8 `CHECK` fatal (`FATAL ERROR`, trace/breakpoint trap) | 133 |
| No crash; `split()` returns the confused value | 0 |

The manifestation is **heap-layout sensitive**, not random. Examples:

- Calling the control `split()` *before* the corrupting parse shifted layout and
  caused an early SIGSEGV; ordering the demonstration first made the
  type-confusion result print deterministically.
- Allocating `new Array(64).fill(0x41)` before the reuse changed the confused
  value's bytes from `\x00\x00\x00` to `[1,` — the confused object's contents,
  not just its type, are influenced by heap state.
- A `Float64Array` / large-string / `Buffer.alloc` spray before the reuse turned
  the outcome into a V8 `CHECK` fatal.
- A second `split()` after heap grooming returned the correct array — the strike
  is one-shot and heap reuse "repairs" it.

This is an exploitable-shape primitive, but turning it into reliable
code execution requires deterministic heap grooming and knowledge of the exact
target binary, which is why the vendor's RCE is build-specific and non-public.

## 7. Remote conditions

Reproduced with `poc/http-target.js` + `poc/remote_poc.py`:

- Vulnerable 26.15.0: one POST → `curl: (52) Empty reply from server`, process
  exit 139. Crash reproduced 5/5 times.
- Fixed 26.15.1: same POST → `HTTP 200`, process survives.

Caveat (verified): the target must **reuse the parsed body**. A minimal handler
that parses, catches, and replies with a constant survived 25 repeat sends on the
vulnerable build — the corruption was latent. Endpoints that echo the body or
run string operations on it crash reliably.

## 8. Scope of this work

Verified here: the vulnerability is real, the version boundary (26.15.0 →
26.15.1) is exact, 22.x/24.x are unaffected, the corruption is a genuine
use-after-free producing type confusion, and the remote DoS is reliable against
reuse-style endpoints.

Not verified / not attempted here: remote code execution. Per the vendor, a
working RCE exploit exists but is specific to one build and was not published.
