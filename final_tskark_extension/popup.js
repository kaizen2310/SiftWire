// popup.js - Combined Logic

document.addEventListener('DOMContentLoaded', () => {
    // UI Elements
    const statusCard = document.getElementById('statusCard');
    const statusIcon = document.getElementById('statusIcon');
    const statusText = document.getElementById('statusText');
    const statusSubtitle = document.getElementById('statusSubtitle');
    const toggleSwitch = document.getElementById('toggleSwitch');

    const startBtn = document.getElementById('startBtn');
    const stopBtn = document.getElementById('stopBtn');
    const captureStatus = document.getElementById('captureStatus');

    // ==========================================
    // SAFEBROWSE LOGIC
    // ==========================================

    function updateSafeBrowseUI(enabled) {
        if (enabled) {
            statusCard.classList.remove('disabled');
            statusIcon.textContent = '🛡️';
            statusText.textContent = 'Protection Active';
            statusSubtitle.textContent = 'SafeBrowse is guarding you';
            toggleSwitch.classList.add('active');
        } else {
            statusCard.classList.add('disabled');
            statusIcon.textContent = '⚠️';
            statusText.textContent = 'Protection Disabled';
            statusSubtitle.textContent = 'SafeBrowse is off';
            toggleSwitch.classList.remove('active');
        }
    }

    // Load initial state
    chrome.storage.local.get(['enabled'], ({ enabled }) => {
        updateSafeBrowseUI(enabled !== false);
    });

    // Toggle click handler
    toggleSwitch.addEventListener('click', () => {
        const isEnabled = !toggleSwitch.classList.contains('active');

        // Update UI immediately
        updateSafeBrowseUI(isEnabled);

        // Save state
        chrome.storage.local.set({ enabled: isEnabled });

        // Notify background
        chrome.runtime.sendMessage({
            type: "toggle",
            enabled: isEnabled
        });
    });

    // ==========================================
    // TSHARK LOGIC
    // ==========================================

    function updateCaptureUI(isPolling) {
        if (isPolling) {
            captureStatus.textContent = "Status: Capturing & Analyzing...";
            captureStatus.style.color = "#00b894";
            startBtn.disabled = true;
            stopBtn.disabled = false;
        } else {
            captureStatus.textContent = "Status: Idle";
            captureStatus.style.color = "#7f8c8d";
            startBtn.disabled = false;
            stopBtn.disabled = true;
        }
    }

    // Check initial polling status
    chrome.runtime.sendMessage({ cmd: "get_status" }, (response) => {
        if (response) {
            updateCaptureUI(response.polling);
        }
    });

    startBtn.addEventListener('click', () => {
        captureStatus.textContent = "Status: Starting...";
        chrome.runtime.sendMessage({ cmd: "start_capture" }, (response) => {
            if (response && response.ok) {
                updateCaptureUI(true);
            } else {
                captureStatus.textContent = "Error: " + (response?.err || "Failed");
                captureStatus.style.color = "#d63031";
            }
        });
    });

    stopBtn.addEventListener('click', () => {
        captureStatus.textContent = "Status: Stopping...";
        chrome.runtime.sendMessage({ cmd: "stop_capture" }, (response) => {
            if (response && response.ok) {
                updateCaptureUI(false);
            } else {
                captureStatus.textContent = "Error: " + (response?.err || "Failed");
                captureStatus.style.color = "#d63031";
            }
        });
    });
});
