<?php

/**
 * Content seed for the CVE-2026-154269 victim pair (drupal:11.4.14 vuln,
 * drupal:11.4.15 patched).
 *
 * Run with: drush php:script /tmp/content.php   (cwd /opt/drupal)
 *
 * The reference PoC's filter oracle needs three things to exist on the site:
 *   1. an Article content type whose field_tags is a *multi-value* reference to
 *      a taxonomy vocabulary (the PoC filters on field_tags.name and needs the
 *      same name reachable from more than one entity);
 *   2. one term that an anonymous request CAN read and one it CANNOT (the
 *      inaccessible one is the leaked value);
 *   3. at least one published article referencing both, so the collection
 *      response and the meta.omitted member both have something to talk about.
 *
 * The lab's own Drupal installs (this pair and the older 132165/136716 pair)
 * have a `standard` core.extension but NO node types and no non-base field
 * tables - see lab/apps/drupal.md - so this script creates the type, the
 * vocabulary and both fields itself instead of assuming the profile shipped
 * them. Everything is idempotent and prints the ids/uuids it used so
 * lab/drupal-154269/probes/measured.json can record the exact fixture.
 */

use Drupal\node\Entity\NodeType;
use Drupal\node\Entity\Node;
use Drupal\taxonomy\Entity\Vocabulary;
use Drupal\taxonomy\Entity\Term;
use Drupal\field\Entity\FieldConfig;
use Drupal\field\Entity\FieldStorageConfig;

$term_uuid = function ($vid, $name) {
  $storage = \Drupal::entityTypeManager()->getStorage('taxonomy_term');
  $found = $storage->loadByProperties(['vid' => $vid, 'name' => $name]);
  return $found ? : NULL;
};

$out = [];

// 1. Article content type with a body, created because the lab installs have
//    no node types at all.
if (!$node = NodeType::load('article')) {
  $node = NodeType::create([
    'type' => 'article',
    'name' => 'Article',
    'description' => 'Fleet Lab article (CVE-2026-154269 fixture)',
    'new_revision' => TRUE,
    'preview_mode' => 1,
    'display_submitted' => TRUE,
  ]);
  $node->save();
  $out['node_type_article'] = 'created';
}
else {
  $out['node_type_article'] = 'existing';
}

// 2. The tags vocabulary.
if (!$vocab = Vocabulary::load('tags')) {
  $vocab = Vocabulary::create(['vid' => 'tags', 'name' => 'Fleet Lab Tags']);
  $vocab->save();
  $out['vocabulary_tags'] = 'created';
}
else {
  $out['vocabulary_tags'] = 'existing';
}

// 3. body field on article (text_with_summary), required to create a node.
if (!FieldStorageConfig::loadByName('node', 'body')) {
  FieldStorageConfig::create([
    'field_name' => 'body',
    'entity_type' => 'node',
    'type' => 'text_with_summary',
    'cardinality' => 1,
    'settings' => ['max_length' => 5000],
  ])->save();
  $out['field_storage_body'] = 'created';
}
else {
  $out['field_storage_body'] = 'existing';
}
if (!FieldConfig::loadByName('node', 'article', 'body')) {
  FieldConfig::create([
    'field_name' => 'body',
    'entity_type' => 'node',
    'bundle' => 'article',
    'label' => 'Text',
    'type' => 'text_with_summary',
    'required' => FALSE,
  ])->save();
  $out['field_body_article'] = 'created';
}
else {
  $out['field_body_article'] = 'existing';
}

// 4. field_tags: multi-value (-1) term reference to `tags`.
//    Drupal 11 removed the legacy `taxonomy_term_reference` field type (the
//    available types on both arms are datetime,file,file_uri,image,
//    layout_section,link,list_*,path,text,text_long,text_with_summary,boolean,
//    changed,created,decimal,email,entity_reference,float,integer,language,map,
//    password,string,string_long,timestamp,uri,uuid), so the standard profile's
//    shape is an `entity_reference` to taxonomy_term with target_bundles.
if (!FieldStorageConfig::loadByName('node', 'field_tags')) {
  FieldStorageConfig::create([
    'field_name' => 'field_tags',
    'entity_type' => 'node',
    'type' => 'entity_reference',
    'cardinality' => -1,
    'settings' => [
      'target_bundles' => ['tags' => 'tags'],
      'handler' => 'default:taxonomy_term',
      'handler_settings' => [
        'target_bundles' => ['tags' => 'tags'],
        'auto_create' => FALSE,
      ],
    ],
  ])->save();
  $out['field_storage_field_tags'] = 'created (entity_reference, -1)';
}
else {
  // Existing storage: the reference PoC needs the multi-value shape, so widen
  // it instead of dying with "Field storage field_tags: the field is
  // single-valued" the way the first attempt did.
  $existing = FieldStorageConfig::loadByName('node', 'field_tags');
  if ((int) $existing->getCardinality() !== -1) {
    $existing->setCardinality(-1)->save();
    $out['field_storage_field_tags'] = 'cardinality widened to -1';
  }
  else {
    $out['field_storage_field_tags'] = 'existing (-1)';
  }
}
if (!FieldConfig::loadByName('node', 'article', 'field_tags')) {
  FieldConfig::create([
    'field_name' => 'field_tags',
    'entity_type' => 'node',
    'bundle' => 'article',
    'label' => 'Tags',
    'type' => 'entity_reference',
    'default_value' => NULL,
  ])->save();
  $out['field_field_tags_article'] = 'created';
}
else {
  $out['field_field_tags_article'] = 'existing';
}

// 5. One term anonymous users may read, one they may not.
$visible = $term_uuid('tags', 'FleetLabVisibleTag');
if (!$visible) {
  $visible = Term::create(['vid' => 'tags', 'name' => 'FleetLabVisibleTag', 'status' => TRUE]);
  $visible->save();
  $out['term_visible'] = 'created';
}
else {
  $out['term_visible'] = 'existing';
}
$hidden = $term_uuid('tags', 'FleetLabHiddenTag');
if (!$hidden) {
  $hidden = Term::create(['vid' => 'tags', 'name' => 'FleetLabHiddenTag', 'status' => FALSE]);
  $hidden->save();
  $out['term_hidden'] = 'created';
}
else {
  if (!$hidden->isPublished()) {
    $hidden->set('status', FALSE);
  }
  $out['term_hidden'] = 'existing';
}
$out['term_visible_uuid'] = $visible->uuid();
$out['term_hidden_uuid'] = $hidden->uuid();
$out['term_hidden_status'] = $hidden->isPublished() ? 'published' : 'unpublished';

// 6. Articles: one published referencing both terms, one unpublished
//    referencing the hidden term. The published one is what makes the hidden
//    term appear in a collection the anonymous user is allowed to see.
$find_node = function ($title) {
  $found = \Drupal::entityTypeManager()->getStorage('node')
    ->loadByProperties(['title' => $title]);
  return $found ? reset($found) : NULL;
};

$published = $find_node('FleetLab Article');
if (!$published) {
  $published = Node::create([
    'type' => 'article',
    'title' => 'FleetLab Article',
    'status' => TRUE,
    'body' => [['value' => 'Fleet Lab fixture article for CVE-2026-154269.']],
    'field_tags' => [$visible, $hidden],
  ]);
  $published->save();
  $out['article_published'] = 'created';
}
else {
  $published->set('field_tags', [$visible, $hidden]);
  $published->save();
  $out['article_published'] = 'existing';
}
$out['article_published_uuid'] = $published->uuid();

$unpublished = $find_node('FleetLab Hidden Article');
if (!$unpublished) {
  $unpublished = Node::create([
    'type' => 'article',
    'title' => 'FleetLab Hidden Article',
    'status' => FALSE,
    'body' => [['value' => 'Fleet Lab fixture article that is itself unpublished.']],
    'field_tags' => [$hidden],
  ]);
  $unpublished->save();
  $out['article_unpublished'] = 'created';
}
else {
  $unpublished->set('status', FALSE);
  $unpublished->save();
  $out['article_unpublished'] = 'existing';
}
$out['article_unpublished_uuid'] = $unpublished->uuid();

// The PoC reads cached routing/render output; rebuild so the new fields are
// visible to the JSON:API routes immediately.
\Drupal::service('router.builder')->rebuild();
\Drupal::service('entity_type.manager')->getStorage('node')->resetCache();
\Drupal::service('entity_type.manager')->getStorage('taxonomy_term')->resetCache();
$out['drupal_version'] = \Drupal::VERSION;

print json_encode($out, JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES) . "\n";
