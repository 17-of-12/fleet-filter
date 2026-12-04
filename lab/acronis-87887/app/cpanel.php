<?php
/**
 * The cPanel API classes the Acronis plugin requires but does not ship.
 *
 * The plugin's user-side entry point is three lines of glue:
 *
 *   require_once "/usr/local/cpanel/php/cpanel.php";        <- cPanel's own class, not in the deb
 *   require_once "/usr/local/cpanel/base/3rdparty/acronisbackup/Application.php";
 *   $app = new Application(new \CPanel);
 *
 * and the WHM layout (Views/layouts/whm.phtml:9) does `require_once '/usr/local/cpanel/php/WHM.php'`.
 * A container that has only the Acronis package therefore cannot execute either entry point: the
 * classes the entry points name do not exist. `Application::__construct(\CPanel $cpanel = null)`
 * also takes the same object as an *optional* argument, and the WHM entry point
 * (/usr/local/cpanel/whostmgr/docroot/cgi/acronisbackup/index.php) passes nothing - which is the
 * whole of CVE-2026-87887: the entry point that receives a session object is authenticated, the
 * one that does not resolves its caller from a server variable instead (see conf/vuln.conf).
 *
 * The complete set of methods the plugin calls on those two classes, enumerated with
 *   grep -rhoi 'cpanel->[a-z0-9_]*(' <the vendor tree>   -> api2 end footer header uapi
 *   grep -rho  'WHM::[a-z_]*('      <the vendor tree>    -> footer header
 * so these stubs implement exactly those. uapi()/api2() answer in the envelope
 * lib/cPanelApi/Client.php reads (`cpanelresult.result.data`, see its getFeatures()), and the
 * feature list it returns is the one BaseController::isAllowToUsePlugin() looks for
 * (`acronisbackup`, PLUGIN_FEATURE).
 *
 * Written by the lab, not shipped by Acronis. See lab/apps/acronis.md.
 */
class CPanel
{
    /** @var string|null the account the front end authenticated for this request */
    private $user;

    /** @var array every API call made through this object, for the lab's own audit */
    public static $calls = [];

    /** The features a cPanel account has once the plugin is installed (PLUGIN_FEATURE + retention). */
    const FEATURES = ['acronisbackup' => 1, 'acronisbackup_30' => 1];

    public function __construct(array $options = [])
    {
        $this->user = $options['user']
            ?? (isset($_SERVER['REMOTE_USER']) ? $_SERVER['REMOTE_USER'] : null)
            ?? (isset($_SERVER['USER']) ? $_SERVER['USER'] : null);
    }

    /**
     * cPanel's uapi. The envelope the plugin's client reads is `cpanelresult` with a `result`
     * member that carries `data`/`errors` (lib/cPanelApi/Client.php:100-110 is the one the
     * authorization path uses), so the answers are shaped that way rather than as a bare array.
     */
    public function uapi($module, $function = '', array $args = [])
    {
        self::$calls[] = sprintf('uapi %s::%s(%s)', $module, $function, json_encode($args));
        if ($module === 'Features' && $function === 'list_features') {
            return ['cpanelresult' => [
                'apiversion' => 2, 'module' => 'Features', 'func' => 'list_features',
                'result' => ['features' => self::FEATURES, 'data' => self::FEATURES],
            ]];
        }
        if ($module === 'Common' && $function === 'version') {
            return ['cpanelresult' => [
                'apiversion' => 2, 'module' => 'Common', 'func' => 'version',
                'result' => ['version' => '11.114.0.6', 'revision' => '11.114.0.6'],
                'data' => ['version' => '11.114.0.6', 'revision' => '11.114.0.6'],
            ]];
        }
        return ['cpanelresult' => [
            'apiversion' => 2, 'module' => $module, 'func' => $function,
            'result' => ['data' => []], 'data' => [],
        ]];
    }

    /** cPanel's api2, used by the same client for MysqlFE::listdbs and friends. */
    public function api2($module, $function = '', array $args = [])
    {
        self::$calls[] = sprintf('api2 %s::%s(%s)', $module, $function, json_encode($args));
        if ($module === 'MysqlFE' && $function === 'listdbs') {
            return ['cpanelresult' => [
                'apiversion' => 1, 'module' => 'MysqlFE', 'func' => 'listdbs',
                'funcdata' => null, 'data' => [], 'error' => null,
            ]];
        }
        return ['cpanelresult' => [
            'apiversion' => 1, 'module' => $module, 'func' => $function,
            'data' => [], 'error' => null,
        ]];
    }

    /** The chrome cPanel prints around a plugin page; the plugin echoes it into its layout. */
    public function header($title = '', $section = '')
    {
        $who = $this->user === null ? '(anonymous)' : htmlspecialchars($this->user, ENT_QUOTES);
        return '<!DOCTYPE html><html><head><meta charset="utf-8"><title>'
            . htmlspecialchars($title === '' ? 'cPanel' : $title, ENT_QUOTES)
            . "</title></head><body data-cpanel-account=\"{$who}\">";
    }

    public function footer()
    {
        return "</body></html>\n";
    }

    /** The plugin's word for "flush the response and stop": cPanel ends the request. */
    public function end()
    {
        return true;
    }

    public function get_user()
    {
        return $this->user;
    }

    public function get_calls()
    {
        return self::$calls;
    }
}
