// =============================================================
// auth.js — AWS Cognito 認証モジュール (stock project)
// =============================================================
// 依存: amazon-cognito-identity-js (CDNまたはnpm)
// <script src="https://cdn.jsdelivr.net/npm/amazon-cognito-identity-js/dist/amazon-cognito-identity.min.js"></script>

// -------------------------------------------------------------
// 設定 (環境変数 or config.js から読み込む)
// -------------------------------------------------------------
const COGNITO_CONFIG = {
  UserPoolId: 'ap-northeast-1_XXXXXXXXX',   // ← 自分のUser Pool IDに変更
  ClientId:   'XXXXXXXXXXXXXXXXXXXXXXXXXX',  // ← 自分のApp Client IDに変更
  Region:     'ap-northeast-1',

  // Google OAuth (Hosted UI) を使う場合
  Domain:       'your-domain.auth.ap-northeast-1.amazoncognito.com', // ← 変更
  RedirectUri:  'http://localhost:3000',      // ← 本番URLに変更
};

// -------------------------------------------------------------
// Cognito ユーザープール初期化
// -------------------------------------------------------------
const userPool = new AmazonCognitoIdentity.CognitoUserPool({
  UserPoolId: COGNITO_CONFIG.UserPoolId,
  ClientId:   COGNITO_CONFIG.ClientId,
});

// =============================================================
// メール＆パスワード: 新規登録
// =============================================================
function signUp(email, password, onSuccess, onError) {
  const attributeList = [
    new AmazonCognitoIdentity.CognitoUserAttribute({ Name: 'email', Value: email }),
  ];

  userPool.signUp(email, password, attributeList, null, (err, result) => {
    if (err) { onError(err); return; }
    onSuccess(result.user);
  });
}

// =============================================================
// メール確認コード検証
// =============================================================
function confirmSignUp(email, code, onSuccess, onError) {
  const cognitoUser = new AmazonCognitoIdentity.CognitoUser({
    Username: email,
    Pool:     userPool,
  });

  cognitoUser.confirmRegistration(code, true, (err, result) => {
    if (err) { onError(err); return; }
    onSuccess(result);
  });
}

// =============================================================
// メール＆パスワード: ログイン
// =============================================================
function signIn(email, password, onSuccess, onError) {
  const authDetails = new AmazonCognitoIdentity.AuthenticationDetails({
    Username: email,
    Password: password,
  });

  const cognitoUser = new AmazonCognitoIdentity.CognitoUser({
    Username: email,
    Pool:     userPool,
  });

  cognitoUser.authenticateUser(authDetails, {
    onSuccess: (session) => {
      const idToken     = session.getIdToken().getJwtToken();
      const accessToken = session.getAccessToken().getJwtToken();
      // トークンをsessionStorageに保存 (XSS対策のためlocalStorageは避ける)
      sessionStorage.setItem('idToken',     idToken);
      sessionStorage.setItem('accessToken', accessToken);
      onSuccess(session);
    },
    onFailure: (err) => onError(err),

    // 初回ログイン時にパスワード変更が必要な場合
    newPasswordRequired: (userAttributes) => {
      onError({ code: 'NewPasswordRequired', userAttributes });
    },
  });
}

// =============================================================
// Googleログイン (Cognito Hosted UI へリダイレクト)
// =============================================================
function signInWithGoogle() {
  const { Domain, ClientId, RedirectUri } = COGNITO_CONFIG;
  const url = `https://${Domain}/oauth2/authorize`
    + `?identity_provider=Google`
    + `&redirect_uri=${encodeURIComponent(RedirectUri)}`
    + `&response_type=CODE`
    + `&client_id=${ClientId}`
    + `&scope=openid+email+profile`;
  window.location.href = url;
}

// =============================================================
// Google OAuth コールバック処理 (リダイレクト後に呼ぶ)
// =============================================================
async function handleGoogleCallback() {
  const params  = new URLSearchParams(window.location.search);
  const code    = params.get('code');
  if (!code) return;

  const { Domain, ClientId, RedirectUri } = COGNITO_CONFIG;
  const res = await fetch(`https://${Domain}/oauth2/token`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
    body: new URLSearchParams({
      grant_type:   'authorization_code',
      client_id:    ClientId,
      redirect_uri: RedirectUri,
      code,
    }),
  });

  if (!res.ok) throw new Error('Token exchange failed');
  const tokens = await res.json();
  sessionStorage.setItem('idToken',     tokens.id_token);
  sessionStorage.setItem('accessToken', tokens.access_token);

  // URLのcodeパラメータをクリア
  window.history.replaceState({}, document.title, window.location.pathname);
  return tokens;
}

// =============================================================
// サインアウト
// =============================================================
function signOut() {
  const cognitoUser = userPool.getCurrentUser();
  if (cognitoUser) cognitoUser.signOut();
  sessionStorage.removeItem('idToken');
  sessionStorage.removeItem('accessToken');
  window.location.href = '/';
}

// =============================================================
// 現在のセッション取得 (有効期限チェック付き)
// =============================================================
function getCurrentSession(onSuccess, onError) {
  const cognitoUser = userPool.getCurrentUser();
  if (!cognitoUser) { onError(new Error('Not authenticated')); return; }

  cognitoUser.getSession((err, session) => {
    if (err || !session.isValid()) { onError(err || new Error('Session invalid')); return; }
    onSuccess(session);
  });
}

// =============================================================
// API Gateway へのリクエスト (IDトークンをAuthorizationヘッダーに付与)
// =============================================================
async function authenticatedFetch(url, options = {}) {
  const idToken = sessionStorage.getItem('idToken');
  if (!idToken) throw new Error('Not authenticated');

  return fetch(url, {
    ...options,
    headers: {
      ...options.headers,
      'Authorization': `Bearer ${idToken}`,
      'Content-Type':  'application/json',
    },
  });
}

// =============================================================
// パスワードリセット: コード送信
// =============================================================
function forgotPassword(email, onSuccess, onError) {
  const cognitoUser = new AmazonCognitoIdentity.CognitoUser({
    Username: email,
    Pool:     userPool,
  });
  cognitoUser.forgotPassword({
    onSuccess: () => onSuccess(),
    onFailure: (err) => onError(err),
  });
}

// =============================================================
// パスワードリセット: 新パスワード確定
// =============================================================
function confirmPassword(email, code, newPassword, onSuccess, onError) {
  const cognitoUser = new AmazonCognitoIdentity.CognitoUser({
    Username: email,
    Pool:     userPool,
  });
  cognitoUser.confirmPassword(code, newPassword, {
    onSuccess: () => onSuccess(),
    onFailure: (err) => onError(err),
  });
}

// =============================================================
// エクスポート (ES Modules環境の場合)
// =============================================================
// export {
//   signUp, confirmSignUp, signIn,
//   signInWithGoogle, handleGoogleCallback,
//   signOut, getCurrentSession,
//   authenticatedFetch,
//   forgotPassword, confirmPassword,
// };
