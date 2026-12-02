import type { SiteRecord } from "../db/repositories.js";
import { buildZipArchive } from "./zip.js";

function escapePhpSingle(val: string): string {
  return val.replace(/\\/g, "\\\\").replace(/'/g, "\\'");
}

/**
 * Generates an installable WordPress plugin (.zip) preconfigured for the given site.
 * Features: automatic shield.js injection, optional Google Fonts removal,
 * and admin settings page under Settings -> Щит-152.
 */
export function buildWordPressPluginZip(
  site: SiteRecord,
  publicBaseUrl: string,
): Buffer {
  const safeSiteId = escapePhpSingle(site.id);
  const safeBaseUrl = escapePhpSingle(publicBaseUrl.replace(/\/+$/, ""));
  const safeDomain = escapePhpSingle(site.domain);

  const phpCode = `<?php
/**
 * Plugin Name: Щит-152 — Автопилот комплаенса (152-ФЗ / 41-ФЗ)
 * Description: Подключает модуль защиты форм и Cookie-баннер Щит-152 для сайта ${safeDomain}, блокирует внешние запросы Google Fonts.
 * Version: 1.0.0
 * Author: Щит-152
 * Requires at least: 5.8
 * Requires PHP: 7.4
 */

if (!defined('ABSPATH')) {
    exit;
}

define('SHIELD152_DEFAULT_SITE_ID', '${safeSiteId}');
define('SHIELD152_DEFAULT_API_BASE', '${safeBaseUrl}');

function shield152_get_option($key, $default = '') {
    $opts = get_option('shield152_settings', array());
    return isset($opts[$key]) ? $opts[$key] : $default;
}

/**
 * Inject shield.js into <head>
 */
add_action('wp_head', function () {
    $site_id = trim((string) shield152_get_option('site_id', SHIELD152_DEFAULT_SITE_ID));
    $api_base = rtrim((string) shield152_get_option('api_base', SHIELD152_DEFAULT_API_BASE), '/');
    if (!$site_id || !$api_base) {
        return;
    }
    $src = esc_url($api_base . '/cdn/shield.js?site_id=' . rawurlencode($site_id));
    echo "\\n<!-- Shield152 152-FZ Compliance -->\\n";
    echo '<script src="' . $src . '" defer></script>' . "\\n";
}, 1);

/**
 * Block external Google Fonts stylesheets to comply with Art. 18(5) 152-FZ
 */
add_filter('style_loader_src', function ($src, $handle) {
    $block_gfonts = shield152_get_option('block_google_fonts', '1');
    if ($block_gfonts !== '1' || empty($src)) {
        return $src;
    }
    if (stripos($src, 'fonts.googleapis.com') !== false || stripos($src, 'fonts.gstatic.com') !== false) {
        return false;
    }
    return $src;
}, 999, 2);

add_filter('wp_resource_hints', function ($urls, $relation_type) {
    $block_gfonts = shield152_get_option('block_google_fonts', '1');
    if ($block_gfonts !== '1') {
        return $urls;
    }
    return array_filter($urls, function ($url) {
        $href = is_array($url) && isset($url['href']) ? $url['href'] : (string) $url;
        return stripos($href, 'fonts.googleapis.com') === false && stripos($href, 'fonts.gstatic.com') === false;
    });
}, 999, 2);

/**
 * Admin settings page
 */
add_action('admin_menu', function () {
    add_options_page(
        'Щит-152 — Настройки комплаенса',
        'Щит-152 (152-ФЗ)',
        'manage_options',
        'shield152-settings',
        'shield152_render_settings_page'
    );
});

add_action('admin_init', function () {
    register_setting('shield152_group', 'shield152_settings');
});

function shield152_render_settings_page() {
    if (!current_user_can('manage_options')) {
        return;
    }
    $site_id = esc_attr((string) shield152_get_option('site_id', SHIELD152_DEFAULT_SITE_ID));
    $api_base = esc_attr((string) shield152_get_option('api_base', SHIELD152_DEFAULT_API_BASE));
    $block_gf = shield152_get_option('block_google_fonts', '1');
    ?>
    <div class="wrap">
      <h1>Щит-152 — Модуль комплаенса 152-ФЗ / 41-ФЗ</h1>
      <p>Плагин автоматически защищает формы сбора ПДн раздельными чекбоксами, выводит Cookie-баннер и фиксирует согласия в реестре.</p>
      <form method="post" action="options.php">
        <?php settings_fields('shield152_group'); ?>
        <table class="form-table">
          <tr>
            <th scope="row"><label for="s152_site_id">ID ресурса (site_id)</label></th>
            <td><input id="s152_site_id" name="shield152_settings[site_id]" type="text" value="<?php echo $site_id; ?>" class="regular-text" /></td>
          </tr>
          <tr>
            <th scope="row"><label for="s152_api_base">Сервер Щит-152</label></th>
            <td><input id="s152_api_base" name="shield152_settings[api_base]" type="url" value="<?php echo $api_base; ?>" class="regular-text" /></td>
          </tr>
          <tr>
            <th scope="row">Локализация шрифтов</th>
            <td>
              <label>
                <input type="checkbox" name="shield152_settings[block_google_fonts]" value="1" <?php checked($block_gf, '1'); ?> />
                Блокировать внешние запросы на <code>fonts.googleapis.com</code> и <code>fonts.gstatic.com</code> (ч. 5 ст. 18 152-ФЗ)
              </label>
            </td>
          </tr>
        </table>
        <?php submit_button('Сохранить настройки'); ?>
      </form>
    </div>
    <?php
}
`;

  const readmeTxt = `=== Щит-152 — Автопилот комплаенса 152-ФЗ и 41-ФЗ ===
Requires at least: 5.8
Tested up to: 6.7
Requires PHP: 7.4
License: MIT

Плагин предварительно настроен для домена ${site.domain} (site_id: ${site.id}).
1. Загрузите этот архив в WordPress: Плагины -> Добавить новый -> Загрузить плагин.
2. Активируйте плагин.
3. Проверьте настройки в разделе Настройки -> Щит-152 (152-ФЗ).
`;

  return buildZipArchive([
    { name: "shield152-compliance/shield152-compliance.php", content: phpCode },
    { name: "shield152-compliance/readme.txt", content: readmeTxt },
  ]);
}
