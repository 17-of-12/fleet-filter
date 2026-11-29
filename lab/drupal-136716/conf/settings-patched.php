<?php
$databases['default']['default'] = [
  'database' => 'drupal_fp',
  'username' => 'drupal',
  'password' => 'drupalpass',
  'host' => 'ff-drupal-db',
  'port' => '3306',
  'driver' => 'mysql',
  'prefix' => '',
  'namespace' => 'Drupal\\mysql\\Driver\\Database\\mysql',
  'autoload' => 'core/modules/mysql/src/Driver/Database/mysql/',
];
$settings['hash_salt'] = 'AXVySntHnNt5-dC_VNB2K2N08MmqK2waeoNyUop3RnJhN7NGkEcskT8sKK5fOni1oU9uj_T4OQ';
$settings['dhash'] = 'f414037bddbfd37b48070936cf4f4cf2231cf0d4402e0c045d16a781505136fc';
$settings['trusted_host_patterns'] = ['.*'];
$settings['config_sync_directory'] = '../config/sync';
$settings['file_private_path'] = '../private';
$databases['default']['default'] = array (
  'database' => 'drupal_fp',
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
