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

function base64UrlToUint8Array(str) {
    const base64 = str.replace(/-/g, "+").replace(/_/g, "/");
    const pad = base64.length % 4 === 0 ? "" : "=".repeat(4 - (base64.length % 4));
    const binary = atob(base64 + pad);
    const bytes = new Uint8Array(binary.length);
    for (let i = 0; i < binary.length; i++) {
        bytes[i] = binary.charCodeAt(i);
    }
    return bytes;
}

async function verifyJwtHS256(token, secret) {
    if (!token || !secret) return null;
    const parts = token.split(".");
    if (parts.length !== 3) return null;

    const [encodedHeader, encodedPayload, encodedSignature] = parts;

    let header;
    let payload;
    try {
        header = JSON.parse(new TextDecoder().decode(base64UrlToUint8Array(encodedHeader)));
        payload = JSON.parse(new TextDecoder().decode(base64UrlToUint8Array(encodedPayload)));
    } catch {
        return null;
    }

    if (header.alg !== "HS256" || header.typ !== "JWT") {
        return null;
    }

    const encoder = new TextEncoder();
    const key = await crypto.subtle.importKey(
        "raw",
        encoder.encode(secret),
        { name: "HMAC", hash: "SHA-256" },
        false,
        ["verify"]
    );

    let signatureBytes;
    try {
        signatureBytes = base64UrlToUint8Array(encodedSignature);
    } catch {
        return null;
    }

    const isValid = await crypto.subtle.verify(
        "HMAC",
        key,
        signatureBytes,
        encoder.encode(`${encodedHeader}.${encodedPayload}`)
    );

    if (!isValid) return null;

    const now = Math.floor(Date.now() / 1000);
    if (typeof payload.exp !== "number" || payload.exp <= now) {
        return null;
    }

    return payload;
}

function escapeHtml(str) {
    return String(str || "")
        .replace(/&/g, "&amp;")
        .replace(/</g, "&lt;")
        .replace(/>/g, "&gt;")
        .replace(/"/g, "&quot;")
        .replace(/'/g, "&#39;");
}

function renderForbiddenPage(username) {
    const safeUser = escapeHtml(username);
    return `<!DOCTYPE html>
<html lang="vi">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>403 Forbidden – Không có quyền truy cập</title>
    <link rel="stylesheet" href="https://fonts.googleapis.com/css2?family=Roboto:wght@400;700&display=swap">
    <link rel="stylesheet" href="/style.css">
</head>
<body>
    <header class="hero hero-danger">
        <div class="container">
            <span class="badge">HTTP 403 – Authorization Failed</span>
            <h1>403 – Không có quyền truy cập</h1>
            <p class="subtitle">Danh tính đã được xác thực, nhưng tài khoản không có quyền vào khu vực /admin</p>
        </div>
    </header>
    <main class="container main-content">
        <section class="card">
            <h2>Từ chối truy cập (Access Denied)</h2>
            <p>Tài khoản GitHub hiện tại: <strong>${safeUser}</strong></p>
            <p>Tài khoản của bạn không nằm trong danh sách <code>ALLOWED_USERS</code> được phép truy cập khu vực nội bộ.</p>
            <div class="actions">
                <a class="btn btn-danger" href="/api/logout">Đăng xuất</a>
                <a class="btn btn-secondary" href="/">Quay lại trang chủ</a>
            </div>
        </section>
    </main>
    <footer class="footer">
        <div class="container">
            <p>Lab 02 – IAM &amp; Zero Trust | Sinh viên: Hoàng Phú Quý – MSSV: 23004321</p>
        </div>
    </footer>
</body>
</html>`;
}

export async function onRequest(context) {
    const { request, env, next } = context;
    const url = new URL(request.url);

    // 1. Authentication (AuthN): Đọc cookie phiên cf_lab_session
    const token = getCookie(request.headers.get("Cookie"), "cf_lab_session");
    if (!token) {
        return Response.redirect(`${url.origin}/login.html?reason=unauthenticated`, 302);
    }

    // 2. Xác minh chữ ký JWT và thời hạn (Fail-closed nếu thiếu SESSION_SECRET)
    const secret = env.SESSION_SECRET;
    if (!secret) {
        return Response.redirect(`${url.origin}/login.html?reason=invalid_token`, 302);
    }

    const payload = await verifyJwtHS256(token, secret);
    if (!payload || !payload.username) {
        return Response.redirect(`${url.origin}/login.html?reason=invalid_token`, 302);
    }

    // 3. Authorization (AuthZ): Kiểm tra username trong ALLOWED_USERS (không phân biệt hoa/thường)
    const allowedList = (env.ALLOWED_USERS || "")
        .split(",")
        .map((u) => u.trim().toLowerCase())
        .filter(Boolean);

    const currentUser = String(payload.username).trim().toLowerCase();
    if (!allowedList.includes(currentUser)) {
        return new Response(renderForbiddenPage(payload.username), {
            status: 403,
            headers: { "Content-Type": "text/html; charset=utf-8" }
        });
    }

    // 4. Hợp lệ cả AuthN và AuthZ -> cho đi tiếp vào tài nguyên /admin
    return next();
}
