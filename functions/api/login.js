function generateRandomHex(byteLength) {
    const bytes = new Uint8Array(byteLength);
    crypto.getRandomValues(bytes);
    return Array.from(bytes, (b) => b.toString(16).padStart(2, "0")).join("");
}

export async function onRequestGet(context) {
    const { request, env } = context;
    const url = new URL(request.url);

    const clientId = env.GITHUB_CLIENT_ID || "";
    const redirectUri = `${url.origin}/api/callback`;
    const state = generateRandomHex(16);

    const authorizeUrl = new URL("https://github.com/login/oauth/authorize");
    authorizeUrl.searchParams.set("client_id", clientId);
    authorizeUrl.searchParams.set("redirect_uri", redirectUri);
    authorizeUrl.searchParams.set("scope", "read:user");
    authorizeUrl.searchParams.set("state", state);

    const headers = new Headers();
    headers.set("Location", authorizeUrl.toString());
    headers.append(
        "Set-Cookie",
        `oauth_state=${state}; Path=/api/callback; HttpOnly; Secure; SameSite=Lax; Max-Age=300`
    );

    return new Response(null, { status: 302, headers });
}
