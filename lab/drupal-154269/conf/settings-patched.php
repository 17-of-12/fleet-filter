<?php
$databases['default']['default'] = array (
  'database' => 'drupal_gp',
  'username' => 'drupal',
  'password' => 'drupalpass',
  'prefix' => '',
  'host' => 'ff-drupal-db',
  'port' => 3306,
  'isolation_level' => 'READ COMMITTED',
  'driver' => 'mysql',
  'namespace' => 'Drupal\\mysql\\Driver\\Database\\mysql',
  'autoload' => 'core/modules/mysql/src/Driver/Database/mysql/',
);
$settings['hash_salt'] = bin2hex(random_bytes(32));
$settings['update_free_access'] = FALSE;
$settings['config_sync_directory'] = $app_root . '/' . $site_path . '/config/sync';
$settings['file_private_path'] = $app_root . '/private';
$settings['trusted_host_patterns'] = ['^127\.0\.0\.1$', '^localhost$', '^192\.168\.7\.226$', '.*'];
