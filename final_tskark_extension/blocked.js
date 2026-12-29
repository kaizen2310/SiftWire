document.addEventListener('DOMContentLoaded', () => {
  const goBackBtn = document.getElementById('goBackBtn');
  const showAdvancedBtn = document.getElementById('showAdvancedBtn');
  const proceedBtn = document.getElementById('proceedBtn');
  const advancedDiv = document.getElementById('advanced');

  // Get the original URL from the current page URL parameters
  const urlParams = new URLSearchParams(window.location.search);
  const originalUrl = urlParams.get('url') || document.referrer;

  goBackBtn.addEventListener('click', () => {
    if (history.length > 1) {
      history.back();
    } else {
      window.location.href = 'about:blank';
    }
  });

  let isAdvancedVisible = false;

  showAdvancedBtn.addEventListener('click', () => {
    if (!isAdvancedVisible) {
      // Show advanced options
      advancedDiv.style.display = 'block';
      showAdvancedBtn.textContent = 'Hide Options';
      isAdvancedVisible = true;
    } else {
      // Hide advanced options
      advancedDiv.style.display = 'none';
      showAdvancedBtn.textContent = 'Visit Anyways';
      isAdvancedVisible = false;
    }
  });

  proceedBtn.addEventListener('click', () => {
    if (confirm('Are you absolutely sure you want to visit this potentially dangerous site?')) {
      // Try to get the original URL from various sources
      let targetUrl = originalUrl;
      
      // If we can't get the original URL, try to extract it from the blocked URL
      if (!targetUrl || targetUrl.includes('blocked.html')) {
        // Parse the URL to try to extract the original domain
        const currentUrl = window.location.href;
        const match = currentUrl.match(/url=([^&]+)/);
        if (match) {
          targetUrl = decodeURIComponent(match[1]);
        } else {
          // Fallback: ask user to enter the URL
          targetUrl = prompt('Please enter the URL you want to visit:');
        }
      }
      
      if (targetUrl && !targetUrl.includes('blocked.html')) {
        // Check if chrome.runtime is available (extension context)
        if (typeof chrome !== 'undefined' && chrome.runtime && chrome.runtime.sendMessage) {
          // Send message to background script to temporarily bypass this URL
          chrome.runtime.sendMessage({
            type: 'bypass',
            url: targetUrl
          }, (response) => {
            // Navigate regardless of response
            window.location.href = targetUrl;
          });
        } else {
          // Fallback: just navigate directly if not in extension context
          window.location.href = targetUrl;
        }
      } else {
        alert('Unable to determine the original URL. Please navigate manually.');
        window.location.href = 'about:blank';
      }
    }
  });
});