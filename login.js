(function () {
    const MESSAGES = {
        unauthenticated: "Vui lòng đăng nhập bằng tài khoản GitHub để truy cập khu vực nội bộ.",
        invalid_token: "Phiên đăng nhập không hợp lệ hoặc đã hết hạn. Vui lòng đăng nhập lại.",
        oauth_cancelled: "Bạn đã hủy quá trình đăng nhập GitHub hoặc thiếu mã xác thực.",
        token_failed: "Không thể hoàn tất xác thực với GitHub. Vui lòng thử đăng nhập lại.",
        invalid_state: "Yêu cầu đăng nhập không hợp lệ (sai tham số state). Vui lòng thử lại từ đầu."
    };

    const params = new URLSearchParams(window.location.search);
    const reason = params.get("reason");
    const box = document.getElementById("reason-box");

    if (!reason || !box) return;

    const msg = Object.prototype.hasOwnProperty.call(MESSAGES, reason)
        ? MESSAGES[reason]
        : "Không thể xác minh lý do chuyển hướng. Vui lòng đăng nhập lại.";

    box.textContent = msg;
    box.classList.remove("hidden");
})();
