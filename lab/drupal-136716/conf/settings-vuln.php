<?php
$databases['default']['default'] = [
  'database' => 'drupal_f',
  'username' => 'drupal',
  'password' => 'drupalpass',
  'host' => 'ff-drupal-db',
  'port' => '3306',
  'driver' => 'mysql',
  'prefix' => '',
  'namespace' => 'Drupal\\mysql\\Driver\\Database\\mysql',
  'autoload' => 'core/modules/mysql/src/Driver/Database/mysql/',
];
$settings['hash_salt'] = 'PRN1bfrF_Iqe6FYfhe8SSPWiEuUNxhPdsYnwT_7Q5s7sVRaYzDRTaZkYhghk_mvVi4EfskjWHQ';
$settings['dhash'] = '058a5033723e2bf205531f1bde4103d2847b82a42f371030f73e66f463aeaf45';
$settings['trusted_host_patterns'] = ['.*'];
$settings['config_sync_directory'] = '../config/sync';
$settings['file_private_path'] = '../private';
$databases['default']['default'] = array (
  'database' => 'drupal_f',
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
