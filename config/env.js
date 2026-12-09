/**
 * Runtime Environment & Config Loader
 * Reads injected window.__ENV__ or process.env without hardcoding secrets or endpoints.
 */
(function (root) {
  'use strict';

  const runtimeEnv =
    (typeof window !== 'undefined' && window.__ENV__) ||
    (typeof process !== 'undefined' && process.env) ||
    {};

  function readStr(key, fallback = '') {
    const val = runtimeEnv[key];
    return typeof val === 'string' && val.trim() !== '' ? val.trim() : fallback;
  }

  function readNum(key, fallback) {
    const raw = runtimeEnv[key];
    if (raw === undefined || raw === null || raw === '') return fallback;
    const parsed = Number(raw);
    return Number.isFinite(parsed) ? parsed : fallback;
  }

  function readBool(key, fallback = false) {
    const raw = runtimeEnv[key];
    if (raw === undefined || raw === null || raw === '') return fallback;
    if (typeof raw === 'boolean') return raw;
    const normalized = String(raw).trim().toLowerCase();
    if (['true', '1', 'yes', 'on'].includes(normalized)) return true;
    if (['false', '0', 'no', 'off'].includes(normalized)) return false;
    return fallback;
  }

  const supabaseUrl = readStr('SUPABASE_URL', '');
  const supabaseAnonKey = readStr('SUPABASE_ANON_KEY', '');

  const config = Object.freeze({
    appName: readStr('APP_NAME', 'ACLC College Ormoc City Library'),
    appEnv: readStr('APP_ENV', 'local'),
    apiBaseUrl: readStr('API_BASE_URL', ''),
    apiKey: readStr('API_KEY', ''),
    apiTimeoutMs: readNum('API_TIMEOUT_MS', 8000),
    authRequired: readBool('AUTH_REQUIRED', false),
    startCleanSlate: readBool('START_CLEAN_SLATE', true),
    dbProvider: readStr('DB_PROVIDER', ''),
    dbUrl: readStr('DB_URL', ''),
    supabaseUrl,
    supabaseAnonKey,
    hasSupabaseAuth() {
      return Boolean(supabaseUrl && supabaseAnonKey);
    },
    storageMode: readStr('STORAGE_MODE', 'local'),
    storageKey: 'aclc_ormoc_library_state_v2',
    scannerBridgeUrl: readStr('SCANNER_BRIDGE_URL', ''),
    pythonApiUrl: readStr('PYTHON_API_URL', ''),
    openLibraryApiUrl: readStr('OPEN_LIBRARY_API_URL', 'https://openlibrary.org/api/books'),
    defaults: {
      loanPeriodDays: readNum('LOAN_PERIOD_DAYS', 14),
      overdueFineRate: readNum('OVERDUE_FINE_RATE', 10),
      maxConcurrentLoans: readNum('MAX_CONCURRENT_LOANS', 3),
      facultyLoanDays: readNum('FACULTY_LOAN_DAYS', 30),
    },
  });

  root.ACLCLibrary = root.ACLCLibrary || {};
  root.ACLCLibrary.config = config;

  if (typeof module !== 'undefined' && module.exports) {
    module.exports = config;
  }
})(typeof window !== 'undefined' ? window : globalThis);
