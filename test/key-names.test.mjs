import { test } from 'node:test';
import assert from 'node:assert/strict';
import { redact, isSensitiveKeyName } from '../dist/index.js';

const sensitive = [
  'password', 'Api_Secret', 'api_secret', 'apiSecret', 'db_password', 'DbPassword',
  'accessToken', 'Access_Token', 'aws_secret_access_key', 'GITHUB_TOKEN', 'OPENAI_API_KEY',
  'STRIPE_SECRET_KEY', 'SLACK_BOT_TOKEN', 'SENTRY_DSN', 'JWT_SECRET', 'SMTP_PASS', 'db_pwd',
  'x-api-key', 'set-cookie', 'proxy-authorization', 'x-auth-token', 'otp', 'user_pin',
  'card_cvv', 'privateKey', 'encryptionKey', 'connectionString', 'seed_phrase', 'mnemonic',
  'idToken', 'sessionId', 'creditCardNumber', 'basic_auth', 'page_access_token', 'ŞİFRE', 'APİ_KEY',
];

// Names that end in KEY and hold a credential, as vendors and frameworks write them.
const credentialKeys = [
  'DD_APP_KEY', 'DD-APPLICATION-KEY', 'appKey', 'APP_KEY', 'SUPABASE_SERVICE_ROLE_KEY', 'service_key',
  'account_key', 'AZURE_STORAGE_KEY', 'NEW_RELIC_LICENSE_KEY', 'consumer_key', 'webhook_key', 'deploy_key',
  'ALGOLIA_ADMIN_KEY', 'auth_key', 'server_key', 'integration_key', 'session_key', 'cookie_key',
  'SECRET_KEY_BASE', 'RAILS_MASTER_KEY', 'signing_key', 'encryption_key', 'client_key', 'jwt_key', 'hmac_key',
  'pagerduty_routing_key', 'Ocp-Apim-Subscription-Key',
];

// Names that end in KEY and hold data.
const dataKeys = [
  'primary_key', 'sort_key', 'partitionKey', 'cache_key', 'foreign_key', 'idempotency_key', 'public_key',
  'publishable_key', 'routing_key', 'storageKey', 'object_key', 'author_key', 'hotkey', 'map_key', 'app_key_id',
];

const readable = [
  'author', 'authority', 'monkey', 'keyboard', 'publicKey', 'tokenizer', 'secretary', 'passport',
  'compass', 'bypass', 'oauth', 'max_tokens', 'input_tokens', 'nextPageToken', 'next_token',
  'continuationToken', 'pageToken', 'secret_name', 'token_type', 'AccessKeyId', 'password_min_length',
  'SSH_AUTH_SOCK', 'username', 'key', 'session', 'spin', 'apiKeyId',
];

test('key names: compound and camel-case credential names are sensitive', () => {
  for (const key of sensitive) assert.ok(isSensitiveKeyName(key), key);
});

test('key names: look-alikes and pagination cursors stay readable', () => {
  for (const key of readable) assert.ok(!isSensitiveKeyName(key), key);
});

test('key names: a process.env dump keeps config and hides credentials', () => {
  const env = {
    NODE_ENV: 'production',
    HOME: '/home/ada',
    DATABASE_PASSWORD: 'pg-pass-1',
    GITHUB_TOKEN: 'gh-1',
    TOKENIZERS_PARALLELISM: 'false',
  };
  assert.deepEqual(redact(env), {
    NODE_ENV: 'production',
    HOME: '/home/ada',
    DATABASE_PASSWORD: '***',
    GITHUB_TOKEN: '***',
    TOKENIZERS_PARALLELISM: 'false',
  });
});

test('key names: a credential that ends in KEY is hidden as a field and in text, a data key in neither', () => {
  const hex = '3f1c9a7be2d04856a1b2c3d4e5f60718293a4b5c';
  for (const key of credentialKeys) {
    assert.ok(isSensitiveKeyName(key), key);
    for (const text of [`${key}=${hex}`, `${key}: ${hex}`, `{"${key}":"${hex}"}`]) assert.ok(!redact(text).includes(hex), text);
  }
  for (const key of dataKeys) {
    assert.ok(!isSensitiveKeyName(key), key);
    for (const text of [`${key}=${hex}`, `{"${key}":"${hex}"}`]) assert.equal(redact(text), text);
  }
});

test('key names: with a space the words are prose', () => {
  const text = 'Service keys: stored in the vault. Session key: rotated weekly.';
  assert.equal(redact(text), text);
});
