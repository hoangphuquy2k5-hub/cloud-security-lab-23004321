export async function onRequestGet(context) {
    const url = new URL(context.request.url);
    const headers = new Headers();
    headers.set("Location", `${url.origin}/`);
    headers.append(
        "Set-Cookie",
        "cf_lab_session=; Path=/; HttpOnly; Secure; SameSite=Lax; Max-Age=0"
    );
    return new Response(null, { status: 302, headers });
}
