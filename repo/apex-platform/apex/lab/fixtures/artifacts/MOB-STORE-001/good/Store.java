class S {
 void f(Context c) {
  EncryptedSharedPreferences.create(c, "p", key, a, b).edit().putString("k", v).apply();
 }
}
