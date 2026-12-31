function getCookie(cookieHeader, name) {
    if (!cookieHeader) return null;
    const cookies = cookieHeader.split(";");
    for (const part of cookies) {
        const [k, ...v] = part.trim().split("=");
        if (k === name) {
            return decodeURIComponent(v.join("="));
        }
    }
    return null;
}

function uint8ArrayToBase64Url(bytes) {
    let binary = "";
    for (let i = 0; i < bytes.length; i++) {
        binary += String.fromCharCode(bytes[i]);
    }
    return btoa(binary).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

function jsonToBase64Url(obj) {
    const bytes = new TextEncoder().encode(JSON.stringify(obj));
    return uint8ArrayToBase64Url(bytes);
}

async function signJwtHS256(payload, secret) {
    const header = { alg: "HS256", typ: "JWT" };
    const encodedHeader = jsonToBase64Url(header);
    const encodedPayload = jsonToBase64Url(payload);
    const data = `${encodedHeader}.${encodedPayload}`;

    const encoder = new TextEncoder();
    const key = await crypto.subtle.importKey(
        "raw",
        encoder.encode(secret),
        { name: "HMAC", hash: "SHA-256" },
        false,
        ["sign"]
    );

    const sigBuffer = await crypto.subtle.sign("HMAC", key, encoder.encode(data));
    const encodedSignature = uint8ArrayToBase64Url(new Uint8Array(sigBuffer));
    return `${data}.${encodedSignature}`;
}

function redirectAndClearState(origin, pathWithQuery) {
    const headers = new Headers();
    headers.set("Location", `${origin}${pathWithQuery}`);
    headers.append(
        "Set-Cookie",
        "oauth_state=; Path=/api/callback; HttpOnly; Secure; SameSite=Lax; Max-Age=0"
    );
    return new Response(null, { status: 302, headers });
}

export async function onRequestGet(context) {
    const { request, env } = context;
    const url = new URL(request.url);
    const code = url.searchParams.get("code");
    const state = url.searchParams.get("state");
    const savedState = getCookie(request.headers.get("Cookie"), "oauth_state");

    // 1. Kiểm tra state chống Login CSRF (dùng 1 lần rồi xóa cookie oauth_state)
    if (!state || !savedState || state !== savedState) {
        return redirectAndClearState(url.origin, "/login.html?reason=invalid_state");
    }

    if (!code) {
        return redirectAndClearState(url.origin, "/login.html?reason=oauth_cancelled");
    }

    const clientId = env.GITHUB_CLIENT_ID;
    const clientSecret = env.GITHUB_CLIENT_SECRET;
    const sessionSecret = env.SESSION_SECRET;
    const redirectUri = `${url.origin}/api/callback`;

    if (!clientId || !clientSecret || !sessionSecret) {
        return redirectAndClearState(url.origin, "/login.html?reason=token_failed");
    }

    // 2. Đổi authorization code lấy access token từ GitHub
    const tokenRes = await fetch("https://github.com/login/oauth/access_token", {
        method: "POST",
        headers: {
            "Accept": "application/json",
            "Content-Type": "application/json"
        },
        body: JSON.stringify({
            client_id: clientId,
            client_secret: clientSecret,
            code,
            redirect_uri: redirectUri
        })
    });

    if (!tokenRes.ok) {
        return redirectAndClearState(url.origin, "/login.html?reason=token_failed");
    }

    const tokenData = await tokenRes.json();
    const accessToken = tokenData.access_token;
    if (!accessToken) {
        return redirectAndClearState(url.origin, "/login.html?reason=token_failed");
    }

    // 3. Gọi GitHub API để lấy username người dùng
    const userRes = await fetch("https://api.github.com/user", {
        headers: {
            "Authorization": `Bearer ${accessToken}`,
            "Accept": "application/vnd.github+json",
            "User-Agent": "cloud-security-lab-23004321"
        }
    });

    if (!userRes.ok) {
        return redirectAndClearState(url.origin, "/login.html?reason=token_failed");
    }

    const userData = await userRes.json();
    if (!userData || !userData.login) {
        return redirectAndClearState(url.origin, "/login.html?reason=token_failed");
    }

    // 4. Tạo JWT HS256 (hết hạn sau 1 giờ), đặt cookie phiên và xóa cookie oauth_state
    const now = Math.floor(Date.now() / 1000);
    const jwt = await signJwtHS256(
        {
            username: userData.login,
            provider: "github",
            iat: now,
            exp: now + 3600
        },
        sessionSecret
    );

    const headers = new Headers();
    headers.set("Location", `${url.origin}/admin/`);
    headers.append(
        "Set-Cookie",
        `cf_lab_session=${jwt}; Path=/; HttpOnly; Secure; SameSite=Lax; Max-Age=3600`
    );
    headers.append(
        "Set-Cookie",
        "oauth_state=; Path=/api/callback; HttpOnly; Secure; SameSite=Lax; Max-Age=0"
    );

    return new Response(null, { status: 302, headers });
}
