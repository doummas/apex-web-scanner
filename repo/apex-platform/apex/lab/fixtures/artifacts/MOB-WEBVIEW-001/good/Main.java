class Main {
 void f(WebView w) {
  // w.getSettings().setAllowFileAccess(true);
  w.getSettings().setJavaScriptEnabled(true);
  w.loadUrl("https://app.example.net/");
 }
}
