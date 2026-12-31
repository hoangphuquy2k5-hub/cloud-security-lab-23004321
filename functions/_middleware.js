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

function normalizePath(rawPathname) {
    let decoded = rawPathname;
    for (let i = 0; i < 3; i++) {
        try {
            const nextVal = decodeURIComponent(decoded);
            if (nextVal === decoded) break;
            decoded = nextVal;
        } catch {
            // Malformed percent-encoding: giữ nguyên để xử lý an toàn
            break;
        }
    }

    const collapsed = decoded.replace(/\\/g, "/").replace(/\/+/g, "/");
    const segments = [];
    for (const seg of collapsed.split("/")) {
        if (!seg || seg === ".") continue;
        if (seg === "..") {
            segments.pop();
        } else {
            segments.push(seg);
        }
    }
    return "/" + segments.join("/").toLowerCase();
}

function withAdminSecurityHeaders(response) {
    const newHeaders = new Headers(response.headers);
    newHeaders.set("Strict-Transport-Security", "max-age=31536000; includeSubDomains; preload");
    newHeaders.set(
        "Content-Security-Policy",
        "default-src 'self'; style-src 'self' https://fonts.googleapis.com; font-src 'self' https://fonts.gstatic.com; img-src 'self' data: https://cdn.jsdelivr.net; frame-ancestors 'none'; base-uri 'self'; form-action 'self'"
    );
    newHeaders.set("X-Frame-Options", "DENY");
    newHeaders.set("X-Content-Type-Options", "nosniff");
    newHeaders.set("Referrer-Policy", "strict-origin-when-cross-origin");
    newHeaders.set("Permissions-Policy", "camera=(), microphone=(), geolocation=(), payment=()");
    newHeaders.set("Cache-Control", "no-store, no-cache, must-revalidate, private");
    newHeaders.set("Pragma", "no-cache");

    return new Response(response.body, {
        status: response.status,
        statusText: response.statusText,
        headers: newHeaders
    });
}

function escapeHtml(str) {
    return String(str || "")
        .replace(/&/g, "&amp;")
        .replace(/</g, "&lt;")
        .replace(/>/g, "&gt;")
        .replace(/"/g, "&quot;")
        .replace(/'/g, "&#39;");
}

function renderForbiddenPage(username, reasonText) {
    const safeUser = escapeHtml(username);
    const safeReason = escapeHtml(reasonText);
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
            <p class="subtitle">Yêu cầu truy cập khu vực nội bộ đã bị từ chối bởi chính sách Zero Trust</p>
        </div>
    </header>
    <main class="container main-content">
        <section class="card">
            <h2>Từ chối truy cập (Access Denied)</h2>
            <p>Tài khoản GitHub hiện tại: <strong>${safeUser}</strong></p>
            <p>${safeReason}</p>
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
    const normalized = normalizePath(url.pathname);

    // Chỉ áp dụng lớp chặn Zero Trust cho khu vực /admin và mọi đường dẫn con
    const isAdminPath = normalized === "/admin" || normalized.startsWith("/admin/");
    if (!isAdminPath) {
        return next();
    }

    // 1. Authentication (AuthN): Đọc cookie phiên cf_lab_session
    const token = getCookie(request.headers.get("Cookie"), "cf_lab_session");
    if (!token) {
        return withAdminSecurityHeaders(
            Response.redirect(`${url.origin}/login.html?reason=unauthenticated`, 302)
        );
    }

    // 2. Xác minh chữ ký JWT và thời hạn (Fail-closed nếu thiếu SESSION_SECRET)
    const secret = env.SESSION_SECRET;
    if (!secret) {
        return withAdminSecurityHeaders(
            Response.redirect(`${url.origin}/login.html?reason=invalid_token`, 302)
        );
    }

    const payload = await verifyJwtHS256(token, secret);
    if (!payload || !payload.username) {
        return withAdminSecurityHeaders(
            Response.redirect(`${url.origin}/login.html?reason=invalid_token`, 302)
        );
    }

    // 3. Context check (NV 13): Kiểm tra quốc gia truy cập nếu có cấu hình ALLOWED_COUNTRY
    const allowedCountriesRaw = (env.ALLOWED_COUNTRY || "").trim();
    if (allowedCountriesRaw) {
        const allowedCountries = allowedCountriesRaw
            .split(",")
            .map((c) => c.trim().toUpperCase())
            .filter(Boolean);
        const userCountry = (request.cf && request.cf.country
            ? String(request.cf.country).trim().toUpperCase()
            : "");
        if (!userCountry || !allowedCountries.includes(userCountry)) {
            return withAdminSecurityHeaders(
                new Response(
                    renderForbiddenPage(
                        payload.username,
                        "Truy cập bị từ chối do điều kiện ngữ cảnh (khu vực/quốc gia không nằm trong chính sách ALLOWED_COUNTRY)."
                    ),
                    {
                        status: 403,
                        headers: { "Content-Type": "text/html; charset=utf-8" }
                    }
                )
            );
        }
    }

    // 4. Authorization (AuthZ): Kiểm tra username trong ALLOWED_USERS
    const allowedList = (env.ALLOWED_USERS || "")
        .split(",")
        .map((u) => u.trim().toLowerCase())
        .filter(Boolean);

    const currentUser = String(payload.username).trim().toLowerCase();
    if (!allowedList.includes(currentUser)) {
        return withAdminSecurityHeaders(
            new Response(
                renderForbiddenPage(
                    payload.username,
                    "Tài khoản của bạn không nằm trong danh sách ALLOWED_USERS được phép truy cập khu vực nội bộ."
                ),
                {
                    status: 403,
                    headers: { "Content-Type": "text/html; charset=utf-8" }
                }
            )
        );
    }

    // 5. RBAC (NV 12): Khu vực /admin/quan-tri yêu cầu có tên trong ADMIN_USERS (fail-closed nếu trống)
    const isQuanTriPath =
        normalized === "/admin/quan-tri" || normalized.startsWith("/admin/quan-tri/");
    if (isQuanTriPath) {
        const adminList = (env.ADMIN_USERS || "")
            .split(",")
            .map((u) => u.trim().toLowerCase())
            .filter(Boolean);
        if (!adminList.includes(currentUser)) {
            return withAdminSecurityHeaders(
                new Response(
                    renderForbiddenPage(
                        payload.username,
                        "Tài khoản của bạn không có vai trò Quản trị (không nằm trong danh sách ADMIN_USERS) để truy cập /admin/quan-tri/."
                    ),
                    {
                        status: 403,
                        headers: { "Content-Type": "text/html; charset=utf-8" }
                    }
                )
            );
        }
    }

    // 6. Hợp lệ -> cho đi tiếp và gắn đủ 6 Security Headers + Cache-Control: no-store
    const res = await next();
    return withAdminSecurityHeaders(res);
}
