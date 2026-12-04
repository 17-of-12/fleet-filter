<?php
/**
 * WHM.php, the other cPanel-provided file the plugin requires (Views/layouts/whm.phtml:9).
 *
 * The vendor tree names exactly two of its static methods:
 *   grep -rho 'WHM::[a-z_]*(' <the vendor tree>   -> WHM::footer  WHM::header
 * The real one renders WHM's page chrome; this stub renders a minimal equivalent and records the
 * account the request was served as, which is the field a reviewer needs in order to tell "the
 * plugin answered this caller" apart from "the plugin answered".
 *
 * Written by the lab, not shipped by Acronis. See lab/apps/acronis.md.
 */
class WHM
{
    public static function header($title = '', $include_ui_js = 0, $include_ui_css = 0)
    {
        $who = isset($_SERVER['REMOTE_USER']) ? $_SERVER['REMOTE_USER']
            : (isset($_SERVER['USER']) ? $_SERVER['USER'] : '(anonymous)');
        echo '<!DOCTYPE html><html><head><meta charset="utf-8"><title>',
            htmlspecialchars($title === '' ? 'WHM' : $title, ENT_QUOTES),
            '</title></head><body data-whm-account="', htmlspecialchars($who, ENT_QUOTES), '">';
        return true;
    }

    public static function footer()
    {
        echo "</body></html>\n";
        return true;
    }
}
