// Public settings for the community forum.
// The "anon / publishable" key is meant to be public: access is controlled by the
// database rules in supabase/schema.sql. NEVER put the "service_role" / "secret" key here.
window.BEAU_COMMUNITY = {
  supabaseUrl: "YOUR_SUPABASE_URL",
  supabaseAnonKey: "YOUR_SUPABASE_PUBLISHABLE_KEY"
};
