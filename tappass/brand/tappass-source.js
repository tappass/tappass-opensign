// "Source code" link on every page of TapPass Sign (AGPL-3.0 section 13: users of the network service
// can get its source). The link itself is in index.html (hardening/patch-opensign-client.mjs); this
// only puts its text in the app language and keeps it in step when the user changes the language.
(function () {
  var TEXT = { nl: 'Broncode', fr: 'Code source', en: 'Source code' };
  function update() {
    var a = document.getElementById('tp-source');
    if (!a) return;
    var lng = '';
    // the same order as the app: ?lng= of a signing link, then the stored choice, then the browser
    try { lng = (new URLSearchParams(location.search).get('lng') || localStorage.getItem('i18nextLng') || navigator.language || 'en').slice(0, 2).toLowerCase(); } catch (e) { lng = 'en'; }
    var t = TEXT[lng] || TEXT.en;
    if (a.textContent !== t) a.textContent = t;
  }
  update();
  document.addEventListener('DOMContentLoaded', update);
  setInterval(update, 1500);
})();
