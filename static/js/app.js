document.addEventListener("DOMContentLoaded", () => {
    const menuBtn = document.getElementById("mobileMenuBtn");
    const sidebar = document.getElementById("sidebar");
    if (menuBtn && sidebar) {
        menuBtn.addEventListener("click", () => sidebar.classList.toggle("open"));
    }

    document.querySelectorAll(".toast").forEach((toast) => {
        const closeBtn = toast.querySelector(".toast-close");
        if (closeBtn) {
            closeBtn.addEventListener("click", () => toast.remove());
        }
        setTimeout(() => {
            if (toast.parentNode) toast.remove();
        }, 6500);
    });

    document.querySelectorAll("[data-toggle-password]").forEach((btn) => {
        btn.addEventListener("click", () => {
            const input = document.getElementById(btn.getAttribute("data-toggle-password"));
            if (!input) return;
            const hidden = input.type === "password";
            input.type = hidden ? "text" : "password";
            btn.textContent = hidden ? "Hide" : "Show";
        });
    });

    document.querySelectorAll("[data-fill-email]").forEach((btn) => {
        btn.addEventListener("click", () => {
            const emailInput = document.getElementById("loginEmail");
            const pwInput = document.getElementById("loginPassword");
            if (emailInput) emailInput.value = btn.getAttribute("data-fill-email") || "";
            if (pwInput) pwInput.value = btn.getAttribute("data-fill-password") || "";
        });
    });

    document.querySelectorAll("[data-fill-policy]").forEach((btn) => {
        btn.addEventListener("click", () => {
            const policyField = document.getElementById("changePolicyInput");
            if (policyField) policyField.value = btn.getAttribute("data-fill-policy") || "";
        });
    });

    const modal = document.getElementById("confirmModal");
    const modalMsg = document.getElementById("confirmModalMessage");
    const modalCancel = document.getElementById("confirmModalCancel");
    const modalProceed = document.getElementById("confirmModalProceed");
    let pendingForm = null;

    if (modal && modalMsg && modalCancel && modalProceed) {
        document.querySelectorAll("form[data-confirm]").forEach((form) => {
            form.addEventListener("submit", (e) => {
                if (form.dataset.confirmed === "true") return;
                e.preventDefault();
                pendingForm = form;
                modalMsg.textContent = form.getAttribute("data-confirm");
                modal.classList.add("open");
            });
        });
        modalCancel.addEventListener("click", () => {
            modal.classList.remove("open");
            pendingForm = null;
        });
        modalProceed.addEventListener("click", () => {
            modal.classList.remove("open");
            if (pendingForm) {
                pendingForm.dataset.confirmed = "true";
                pendingForm.submit();
            }
        });
    }

    const fileInput = document.getElementById("fileInput");
    const fileMetaBox = document.getElementById("fileMetaBox");
    const dropzone = document.getElementById("dropzone");

    function updateFileMeta(file) {
        if (!fileMetaBox) return;
        if (!file) {
            fileMetaBox.style.display = "none";
            return;
        }
        const kb = (file.size / 1024).toFixed(1);
        const mb = (file.size / (1024 * 1024)).toFixed(2);
        const label = file.size >= 1024 * 1024 ? `${mb} MB` : `${kb} KB`;
        fileMetaBox.textContent = `Selected: ${file.name} (${label})`;
        fileMetaBox.style.display = "block";
    }

    if (fileInput) {
        fileInput.addEventListener("change", () => updateFileMeta(fileInput.files[0]));
    }

    if (dropzone && fileInput) {
        ["dragenter", "dragover"].forEach((evt) => {
            dropzone.addEventListener(evt, (e) => {
                e.preventDefault();
                dropzone.classList.add("dragover");
            });
        });
        ["dragleave", "drop"].forEach((evt) => {
            dropzone.addEventListener(evt, (e) => {
                e.preventDefault();
                dropzone.classList.remove("dragover");
            });
        });
        dropzone.addEventListener("drop", (e) => {
            if (e.dataTransfer && e.dataTransfer.files.length) {
                fileInput.files = e.dataTransfer.files;
                updateFileMeta(fileInput.files[0]);
            }
        });
    }

    const policyModeSelect = document.getElementById("policyModeSelect");
    const presetPanel = document.getElementById("policyPresetPanel");
    const builderPanel = document.getElementById("policyBuilderPanel");
    const customPanel = document.getElementById("policyCustomPanel");
    const policyInput = document.getElementById("accessPolicyInput");
    const presetSelect = document.getElementById("policyPresetSelect");

    function syncPolicyMode() {
        if (!policyModeSelect) return;
        const mode = policyModeSelect.value;
        if (presetPanel) presetPanel.style.display = mode === "preset" ? "block" : "none";
        if (builderPanel) builderPanel.style.display = mode === "builder" ? "block" : "none";
        if (customPanel) customPanel.style.display = mode === "custom" ? "block" : "none";
    }

    if (policyModeSelect) {
        policyModeSelect.addEventListener("change", syncPolicyMode);
        syncPolicyMode();
    }

    if (presetSelect && policyInput) {
        presetSelect.addEventListener("change", () => {
            policyInput.value = presetSelect.value;
        });
    }

    const validatePolicyBtn = document.getElementById("validatePolicyBtn");
    const policyFeedback = document.getElementById("policyValidateFeedback");
    if (validatePolicyBtn && policyInput && policyFeedback) {
        validatePolicyBtn.addEventListener("click", async () => {
            const csrfMeta = document.querySelector('meta[name="csrf-token"]');
            const csrfToken = csrfMeta ? csrfMeta.getAttribute("content") : "";
            policyFeedback.textContent = "Validating policy syntax...";
            try {
                const res = await fetch("/api/validate-policy", {
                    method: "POST",
                    headers: {
                        "Content-Type": "application/json",
                        "X-CSRFToken": csrfToken,
                    },
                    body: JSON.stringify({ policy: policyInput.value }),
                });
                const data = await res.json();
                if (res.ok && data.valid) {
                    policyInput.value = data.normalized;
                    policyFeedback.className = "alert alert-success";
                    policyFeedback.textContent = `Valid CP-ABE policy: ${data.normalized}`;
                } else {
                    policyFeedback.className = "alert alert-danger";
                    policyFeedback.textContent = data.error || "Invalid policy syntax.";
                }
            } catch (_err) {
                policyFeedback.className = "alert alert-danger";
                policyFeedback.textContent = "Could not reach validation endpoint.";
            }
        });
    }

    const uploadForm = document.getElementById("uploadForm");
    const uploadSubmitBtn = document.getElementById("uploadSubmitBtn");
    const uploadProgressWrap = document.getElementById("uploadProgressWrap");
    const uploadProgressBar = document.getElementById("uploadProgressBar");
    if (uploadForm && uploadSubmitBtn && uploadProgressWrap && uploadProgressBar) {
        uploadForm.addEventListener("submit", () => {
            uploadSubmitBtn.disabled = true;
            uploadSubmitBtn.textContent = "Encrypting...";
            uploadProgressWrap.classList.add("active");
            uploadProgressBar.style.width = "75%";
        });
    }
});
