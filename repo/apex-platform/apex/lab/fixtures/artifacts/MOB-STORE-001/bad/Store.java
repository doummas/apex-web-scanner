class S {
 void f(Context c) {
  c.openFileOutput("x", Context.MODE_WORLD_READABLE);
  c.getSharedPreferences("p", 0).edit().putString("password", pw).apply();
  Log.d("t", "token=" + token);
  File d = Environment.getExternalStorageDirectory();
 }
}
