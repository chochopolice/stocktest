// =============================================================
// auth-guard.js — 認証ガード (index.html の先頭で読み込む)
// =============================================================
// 未ログインユーザーを login.html へリダイレクトします。
// <script src="auth-guard.js"></script> を index.html の
// <head> 内・最初のスクリプトとして追加してください。
// =============================================================

(function () {
  'use strict';

  // ログイン不要なパス（必要に応じて追加）
  const PUBLIC_PATHS = ['/login.html', '/reset-password.html'];

  const currentPath = window.location.pathname;
  const isPublic    = PUBLIC_PATHS.some(p => currentPath.endsWith(p));

  if (isPublic) return; // ログインページ自体はガード不要

  // -------------------------------------------------
  // セッション確認: Cognito SDK が読み込まれている前提
  // -------------------------------------------------
  function checkAuth() {
    // amazon-cognito-identity-js が必要
    if (typeof AmazonCognitoIdentity === 'undefined') {
      console.warn('auth-guard: Cognito SDK not loaded yet, retrying...');
      setTimeout(checkAuth, 100);
      return;
    }

    const userPool = new AmazonCognitoIdentity.CognitoUserPool({
      UserPoolId: window.COGNITO_CONFIG?.UserPoolId || 'ap-northeast-1_XXXXXXXXX',
      ClientId:   window.COGNITO_CONFIG?.ClientId   || 'XXXXXXXXXXXXXXXXXXXXXXXXXX',
    });

    const cognitoUser = userPool.getCurrentUser();

    if (!cognitoUser) {
      redirect();
      return;
    }

    cognitoUser.getSession((err, session) => {
      if (err || !session || !session.isValid()) {
        redirect();
        return;
      }

      // セッション有効 → IDトークンをsessionStorageへ更新
      const idToken     = session.getIdToken().getJwtToken();
      const accessToken = session.getAccessToken().getJwtToken();
      sessionStorage.setItem('idToken',     idToken);
      sessionStorage.setItem('accessToken', accessToken);

      // ユーザー情報をグローバルに公開 (app.js から参照可能)
      window.currentUser = {
        email:       session.getIdToken().payload['email'],
        username:    session.getIdToken().payload['cognito:username'],
        idToken,
        accessToken,
      };

      // カスタムイベントで app.js に通知
      document.dispatchEvent(new CustomEvent('auth:ready', { detail: window.currentUser }));
    });
  }

  function redirect() {
    const returnTo = encodeURIComponent(window.location.href);
    window.location.href = `/login.html?returnTo=${returnTo}`;
  }

  // DOM構築前に実行（ページがフラッシュしないよう即時実行）
  checkAuth();
})();


// =============================================================
// index.html への追加手順
// =============================================================
//
// 1. <head> の最初に Cognito SDK を読み込む:
//
//    <script src="https://cdn.jsdelivr.net/npm/amazon-cognito-identity-js/dist/amazon-cognito-identity.min.js"></script>
//    <script src="auth-guard.js"></script>
//
// 2. Cognito設定をグローバルに定義（auth-guard.js より前に書く）:
//
//    <script>
//      window.COGNITO_CONFIG = {
//        UserPoolId: 'ap-northeast-1_XXXXXXXXX',
//        ClientId:   'XXXXXXXXXXXXXXXXXXXXXXXXXX',
//      };
//    </script>
//
// 3. app.js でログインユーザー情報を使う:
//
//    document.addEventListener('auth:ready', (e) => {
//      const { email, idToken } = e.detail;
//      console.log('Logged in as:', email);
//      // IDトークンをAPIリクエストに使う
//    });
//
// 4. ログアウトボタン:
//
//    <button onclick="signOut()">ログアウト</button>
//    <script src="auth.js"></script>
//
// =============================================================
