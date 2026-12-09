/**
 * Local runtime environment for ACLC Library Portal & Dashboard.
 * Contains only public client-side Supabase URL and Anon Key (protected by RLS).
 */
window.__ENV__ = Object.assign(window.__ENV__ || {}, {
  APP_NAME: 'ACLC College Ormoc City Library',
  APP_ENV: 'production',
  SUPABASE_URL: 'https://prrsqfuhjfrlretdrzxu.supabase.co',
  SUPABASE_ANON_KEY: 'eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJpc3MiOiJzdXBhYmFzZSIsInJlZiI6InBycnNxZnVoamZybHJldGRyenh1Iiwicm9sZSI6ImFub24iLCJpYXQiOjE3OTYzMDI3OTAsImV4cCI6MjExMTg3ODc5MH0.td6AhL4VKZYbt1TMMjFERPq69DrQmQ7CRxCHhujHfQI',
  STORAGE_MODE: 'supabase',
  LOAN_PERIOD_DAYS: 14,
  OVERDUE_FINE_RATE: 5,
  MAX_CONCURRENT_LOANS: 5
});
