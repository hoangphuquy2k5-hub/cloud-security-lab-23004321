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

export async function onRequestGet(context) {
    const { request, env } = context;
    const url = new URL(request.url);
    const code = url.searchParams.get("code");

    if (!code) {
        return Response.redirect(`${url.origin}/login.html?reason=oauth_cancelled`, 302);
    }

    const clientId = env.GITHUB_CLIENT_ID;
    const clientSecret = env.GITHUB_CLIENT_SECRET;
    const sessionSecret = env.SESSION_SECRET;
    const redirectUri = `${url.origin}/api/callback`;

    if (!clientId || !clientSecret || !sessionSecret) {
        return Response.redirect(`${url.origin}/login.html?reason=token_failed`, 302);
    }

    // 1. Đổi authorization code lấy access token từ GitHub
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
        return Response.redirect(`${url.origin}/login.html?reason=token_failed`, 302);
    }

    const tokenData = await tokenRes.json();
    const accessToken = tokenData.access_token;
    if (!accessToken) {
        return Response.redirect(`${url.origin}/login.html?reason=token_failed`, 302);
    }

    // 2. Gọi GitHub API để lấy username người dùng
    const userRes = await fetch("https://api.github.com/user", {
        headers: {
            "Authorization": `Bearer ${accessToken}`,
            "Accept": "application/vnd.github+json",
            "User-Agent": "cloud-security-lab-23004321"
        }
    });

    if (!userRes.ok) {
        return Response.redirect(`${url.origin}/login.html?reason=token_failed`, 302);
    }

    const userData = await userRes.json();
    if (!userData || !userData.login) {
        return Response.redirect(`${url.origin}/login.html?reason=token_failed`, 302);
    }

    // 3. Tạo JWT HS256 (hết hạn sau 1 giờ) và gắn vào cookie cf_lab_session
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

    return new Response(null, { status: 302, headers });
}
