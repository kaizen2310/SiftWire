
const SERVER_BASE = "http://127.0.0.1:5001";
const TSHARK_SERVICE = "http://127.0.0.1:5000";
const POLL_SECONDS = 8;
const RULE_BASE_ID_TSHARK = 10000; 

let unsafeUrls = new Set();
let safeUrls = new Set();
let unsafeIps = new Set();
let safeIps = new Set();
let bypassedHosts = new Set();
let polling = false;
const pollAlarmName = "ai_server_poll";


async function updateSiftWireRules() {
    try {
        console.log(" [SiftWire] Starting rules update...");

        const maliciousSources = [
            "https://openphish.com/feed.txt",
            "https://urlhaus.abuse.ch/downloads/text/",
            "https://phishunt.io/feed.txt",
            "https://phishstats.info/phish_score.csv",
            "https://raw.githubusercontent.com/mitchellkrogza/Phishing.Database/master/phishing-links.txt"
        ];

        let maliciousUrls = [];

        for (const src of maliciousSources) {
            try {
                
                const response = await fetch(src);
                const text = await response.text();

                let lines;
                if (src.includes('phish_score.csv')) {
                    lines = text.split("\n").slice(1).map(line => line.split(',')[0]).filter(url => url && url.includes('.') && !url.startsWith('http') === false);
                } else {
                    lines = text.split("\n").map(u => u.trim()).filter(u => u.length > 5 && u.includes('.') && !u.startsWith('#'));
                }

                maliciousUrls = maliciousUrls.concat(lines);
            } catch (e) {
                console.warn(" Failed to fetch", src, e);
            }
        }

        maliciousUrls = [...new Set(maliciousUrls)].slice(0, 1800);

        let maliciousRules = maliciousUrls.map((url, index) => ({
            id: index + 1,
            priority: 1,
            action: { type: "redirect", redirect: { extensionPath: "/blocked.html" } },
            condition: {
                urlFilter: url.replace(/^https?:\/\//, '*://'),
                resourceTypes: ["main_frame"]
            }
        }));

        const redirectBlockRules = [
            { id: 2001, priority: 2, action: { type: "redirect", redirect: { extensionPath: "/blocked.html" } }, condition: { urlFilter: "*://*.bit.ly/*", resourceTypes: ["main_frame"] } },
            { id: 2002, priority: 2, action: { type: "redirect", redirect: { extensionPath: "/blocked.html" } }, condition: { urlFilter: "*://*.tinyurl.com/*", resourceTypes: ["main_frame"] } },
           
            { id: 2003, priority: 2, action: { type: "redirect", redirect: { extensionPath: "/blocked.html" } }, condition: { urlFilter: "*://*.adf.ly/*", resourceTypes: ["main_frame"] } },
            { id: 2012, priority: 2, action: { type: "redirect", redirect: { extensionPath: "/blocked.html" } }, condition: { urlFilter: "*://*.linkvertise.com/*", resourceTypes: ["main_frame"] } },
            { id: 2026, priority: 2, action: { type: "redirect", redirect: { extensionPath: "/blocked.html" } }, condition: { urlFilter: "*://*/*?url=http*", resourceTypes: ["main_frame"] } }
        ];

        const adBlockRules = [
            { id: 3001, priority: 1, action: { type: "block" }, condition: { urlFilter: "*://*.doubleclick.net/*", resourceTypes: ["script", "image", "xmlhttprequest"] } },
            { id: 3002, priority: 1, action: { type: "block" }, condition: { urlFilter: "*://*.googlesyndication.com/*", resourceTypes: ["script", "image", "xmlhttprequest"] } },
            { id: 3003, priority: 1, action: { type: "block" }, condition: { urlFilter: "*://*.google-analytics.com/*", resourceTypes: ["script", "image", "xmlhttprequest"] } },
            { id: 3011, priority: 1, action: { type: "block" }, condition: { urlFilter: "*://*.popads.net/*", resourceTypes: ["main_frame", "sub_frame"] } },
            { id: 3013, priority: 1, action: { type: "block" }, condition: { urlFilter: "*://*.propellerads.com/*", resourceTypes: ["main_frame", "sub_frame", "script"] } }
        ];

        const allRules = [...maliciousRules, ...redirectBlockRules, ...adBlockRules];

      
        await chrome.declarativeNetRequest.updateDynamicRules({
            removeRuleIds: Array.from({ length: 5000 }, (_, i) => i + 1),
            addRules: allRules
        });

        chrome.storage.local.set({
            lastUpdate: new Date().toISOString(),
            maliciousUrlsCount: maliciousRules.length,
            redirectRulesCount: redirectBlockRules.length,
            adRulesCount: adBlockRules.length
        });

        console.log(`✅ [SiftWire] Updated ${allRules.length} rules.`);

    } catch (e) {
        console.error(" [SiftWire] Failed to update rules", e);
    }
}



async function fetchJson(path) {
    try {
        const r = await fetch(`${SERVER_BASE}${path}`, { cache: "no-store" });
        if (!r.ok) throw new Error(`HTTP ${r.status}`);
        return await r.json();
    } catch (e) {
        console.warn("Server fetch failed", path, e);
        throw e;
    }
}

function normalizeUrlToOrigin(u) {
    if (!u) return "";
    try {
        const p = new URL(u);
        return p.origin.replace(/\/$/, "");
    } catch (e) {
        return u.replace(/\/$/, "");
    }
}

async function updateTsharkRules() {
    try {
        const [unsafe_urls_data, safe_urls_data, unsafe_ips_data, safe_ips_data] = await Promise.all([
            fetchJson("/unsafe_urls").catch(() => ({ unsafe_urls: [] })),
            fetchJson("/safe_urls").catch(() => ({ safe_urls: [] })),
            fetchJson("/unsafe_ips").catch(() => ({ unsafe_ips: [] })),
            fetchJson("/safe_ips").catch(() => ({ safe_ips: [] }))
        ]);

        unsafeUrls = new Set((unsafe_urls_data.unsafe_urls || []).map(s => normalizeUrlToOrigin(s)));
        safeUrls = new Set((safe_urls_data.safe_urls || []).map(s => normalizeUrlToOrigin(s)));
        unsafeIps = new Set((unsafe_ips_data.unsafe_ips || []).map(s => String(s)));
        safeIps = new Set((safe_ips_data.safe_ips || []).map(s => String(s)));

        await chrome.storage.local.set({
            unsafeUrls: Array.from(unsafeUrls),
            safeUrls: Array.from(safeUrls),
            unsafeIps: Array.from(unsafeIps),
            safeIps: Array.from(safeIps),
            serverReachable: true,
            lastFetch: new Date().toISOString()
        });

        await applyTsharkBlockingRules();

    } catch (e) {
        console.warn("updateTsharkRules error:", e);
        await chrome.storage.local.set({ serverReachable: false });
    }
}

async function applyTsharkBlockingRules() {
    try {
        const { enabled } = await chrome.storage.local.get("enabled");
        const existing = await chrome.declarativeNetRequest.getDynamicRules();
        const existingTsharkIds = existing.filter(r => r.id >= RULE_BASE_ID_TSHARK).map(r => r.id);

        if (existingTsharkIds.length) {
            await chrome.declarativeNetRequest.updateDynamicRules({ removeRuleIds: existingTsharkIds });
        }

        if (enabled === false) {
            return;
        }

        const rules = [];
        let idCounter = RULE_BASE_ID_TSHARK;

        function hostToFilter(hostOrOrigin) {
            try {
                const parsed = new URL(hostOrOrigin);
                return `||${parsed.hostname}^`;
            } catch (e) {
                return `||${hostOrOrigin.replace(/^https?:\/\//, "").replace(/\/$/, "")}^`;
            }
        }

        Array.from(unsafeUrls).forEach((origin) => {
            if (!origin) return;
            const hostCheck = origin.replace(/^https?:\/\//, "").replace(/\/$/, "").toLowerCase();
            if (bypassedHosts.has(hostCheck)) return;
            const filter = hostToFilter(origin);
            const rule = {
                id: idCounter++,
                priority: 1,
                action: { type: "redirect", redirect: { extensionPath: "/blocked.html" } },
                condition: {
                    urlFilter: filter,
                    resourceTypes: ["main_frame", "sub_frame"]
                }
            };
            rules.push(rule);
        });

        Array.from(unsafeIps).forEach((ip) => {
            if (!ip) return;
            const filter = `||${ip}^`;
            const rule = {
                id: idCounter++,
                priority: 1,
                action: { type: "redirect", redirect: { extensionPath: "/blocked.html" } },
                condition: {
                    urlFilter: filter,
                    resourceTypes: ["main_frame", "sub_frame"]
                }
            };
            rules.push(rule);
        });

        if (rules.length > 15000) {
            rules.splice(15000); 
        }

        if (rules.length) {
            await chrome.declarativeNetRequest.updateDynamicRules({ addRules: rules });
            console.info(`[DNR] Added ${rules.length} Tshark blocking rules`);
        }

    } catch (e) {
        console.error("applyTsharkBlockingRules error:", e);
        await chrome.storage.local.set({ dnrError: String(e) });
    }
}

async function startPolling() {
    if (polling) return;
    polling = true;
    await updateTsharkRules();
    chrome.alarms.create(pollAlarmName, { periodInMinutes: POLL_SECONDS / 60 });
}

function stopPolling() {
    polling = false;
    chrome.alarms.clear(pollAlarmName);
}



chrome.runtime.onInstalled.addListener(() => {
    console.log(" Tshark SiftWire Shield installed");
    chrome.storage.local.set({ enabled: true });
    updateSiftWireRules();
    updateTsharkRules(); 
});

chrome.runtime.onStartup.addListener(() => {
    console.log(" Browser started");
    chrome.storage.local.get("enabled", ({ enabled }) => {
        if (enabled !== false) {
            updateSiftWireRules();
            updateTsharkRules(); 
        }
    });

    (async function initTshark() {
        const data = await chrome.storage.local.get(["unsafeUrls", "safeUrls", "unsafeIps", "safeIps"]);
        try {
            if (data.unsafeUrls) unsafeUrls = new Set(data.unsafeUrls.map(normalizeUrlToOrigin));
            if (data.safeUrls) safeUrls = new Set(data.safeUrls.map(normalizeUrlToOrigin));
            if (data.unsafeIps) unsafeIps = new Set(data.unsafeIps.map(String));
            if (data.safeIps) safeIps = new Set(data.safeIps.map(String));

            
            await applyTsharkBlockingRules();
        } catch (e) { console.warn("init restore:", e); }

  
        fetch(`${SERVER_BASE}/parent`, {
            method: "POST",
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify({ parent: "DEBUG_INIT", source: "extension_loaded" })
        }).catch(e => console.error("Debug ping failed", e));
    })();
});

chrome.alarms.onAlarm.addListener((alarm) => {
    if (alarm.name === "updateRules") {
        chrome.storage.local.get("enabled", ({ enabled }) => {
            if (enabled !== false) updateSiftWireRules();
        });
    } else if (alarm.name === pollAlarmName && polling) {
        updateTsharkRules();
    }
});

chrome.alarms.create("updateRules", { periodInMinutes: 360 });

chrome.runtime.onMessage.addListener((msg, sender, sendResponse) => {
  
    if (msg.type === "toggle") {
        console.log(`🔧 Toggle received: ${msg.enabled ? 'ON' : 'OFF'}`);
        if (msg.enabled) {
            updateSiftWireRules();
            applyTsharkBlockingRules();
        } else {
            (async () => {
                const existing = await chrome.declarativeNetRequest.getDynamicRules();
                const tsharkIds = existing.filter(r => r.id >= RULE_BASE_ID_TSHARK).map(r => r.id);
                const staticIds = Array.from({ length: 5000 }, (_, i) => i + 1);
                await chrome.declarativeNetRequest.updateDynamicRules({
                    removeRuleIds: [...staticIds, ...tsharkIds],
                    addRules: []
                });
                console.log(" SiftWire rules removed");
            })().catch(e => console.error("Failed to remove rules on toggle off:", e));
        }
    } else if (msg.type === "bypass") {
        try {
            const parsed = new URL(msg.url);
            const host = parsed.hostname.replace(/^www\./, "").toLowerCase();
            if (host) {
                bypassedHosts.add(host);
                chrome.storage.local.set({ bypassedHosts: Array.from(bypassedHosts) });
                applyTsharkBlockingRules();
            }
            sendResponse({ success: true, bypassed: host });
        } catch (e) {
            sendResponse({ success: false, error: String(e) });
        }
        return true;
    }


    if (msg.cmd === "start_capture") {
        fetch(`${TSHARK_SERVICE}/start_capture`, { method: "POST" })
            .then(r => r.json())
            .then(d => {
                console.log("Capture started:", d);
                startPolling();
                sendResponse({ ok: true });
            })
            .catch(e => {
                console.error("Capture start failed:", e);
                sendResponse({ ok: false, err: String(e) });
            });
        return true;
    }

    if (msg.cmd === "stop_capture") {
        fetch(`${TSHARK_SERVICE}/stop_capture`, { method: "POST" })
            .then(r => r.json())
            .then(d => {
                console.log("Capture stopped:", d);
                stopPolling();
                sendResponse({ ok: true });
            })
            .catch(e => {
                console.error("Capture stop failed:", e);
                sendResponse({ ok: false, err: String(e) });
            });
        return true;
    }

    if (msg.cmd === "get_status") {
        sendResponse({ polling: polling });
    }
});


chrome.webRequest.onResponseStarted.addListener(
    (details) => {
        if (details.tabId === -1 || !details.ip) return;
        if (!details.url.startsWith("http")) return;

        try {
            const urlObj = new URL(details.url);
            const parent = urlObj.hostname.replace(/^www\./, "");
            const sourceIp = details.ip;

            if (details.type === "main_frame" || details.type === "xmlhttprequest") {
                fetch(`${SERVER_BASE}/parent`, {
                    method: "POST",
                    headers: { "Content-Type": "application/json" },
                    body: JSON.stringify({ parent, source: sourceIp, timestamp: new Date().toISOString() })
                }).catch(e => { /* ignore */ });
            }
        } catch (e) { }
    },
    { urls: ["<all_urls>"] }
);
