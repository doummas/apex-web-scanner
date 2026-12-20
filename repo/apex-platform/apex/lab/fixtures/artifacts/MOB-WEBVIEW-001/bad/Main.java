class Main {
 void f(WebView w) {
  w.getSettings().setJavaScriptEnabled(true);
  w.addJavascriptInterface(new Bridge(), "b");
  w.getSettings().setAllowUniversalAccessFromFileURLs(true);
  w.loadUrl(getIntent().getDataString());
 }
 void onReceivedSslError(WebView v, SslErrorHandler h, SslError e) { h.proceed(); }
}
