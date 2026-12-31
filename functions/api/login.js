export async function onRequestGet(context) {
    const { request, env } = context;
    const url = new URL(request.url);

    const clientId = env.GITHUB_CLIENT_ID || "";
    const redirectUri = `${url.origin}/api/callback`;

    const authorizeUrl = new URL("https://github.com/login/oauth/authorize");
    authorizeUrl.searchParams.set("client_id", clientId);
    authorizeUrl.searchParams.set("redirect_uri", redirectUri);
    authorizeUrl.searchParams.set("scope", "read:user");

    return Response.redirect(authorizeUrl.toString(), 302);
}
