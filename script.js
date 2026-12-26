// Local file uses the local server; a deployed site uses its own address
const API = location.protocol === "file:" ? "http://127.0.0.1:5000" : "";

const trustedSites = {
    ecommerce: [
        { name: "Amazon India", url: "https://www.amazon.in" },
        { name: "Flipkart", url: "https://www.flipkart.com" },
        { name: "Myntra", url: "https://www.myntra.com" },
        { name: "Meesho", url: "https://www.meesho.com" }
    ],
    healthcare: [
        { name: "Apollo Hospitals", url: "https://www.apollohospitals.com" },
        { name: "Practo", url: "https://www.practo.com" },
        { name: "Tata 1mg", url: "https://www.1mg.com" }
    ],
    education: [
        { name: "NPTEL", url: "https://nptel.ac.in" },
        { name: "Coursera", url: "https://www.coursera.org" },
        { name: "Khan Academy", url: "https://www.khanacademy.org" }
    ],
    government: [
        { name: "India Portal", url: "https://www.india.gov.in" },
        { name: "DigiLocker", url: "https://www.digilocker.gov.in" },
        { name: "Passport Seva", url: "https://www.passportindia.gov.in" }
    ]
};

let selectedSector = "";

function titleCase(value) {
    return value
        .split("-")
        .map(part => part.charAt(0).toUpperCase() + part.slice(1))
        .join(" ");
}

let signUpMode = false;

function showError(message) {
    const error = document.getElementById("login-error");
    error.textContent = message;
    error.classList.toggle("hidden", !message);
}

function toggleAuthMode() {
    signUpMode = !signUpMode;
    showError("");
    document.getElementById("confirm-group").classList.toggle("hidden", !signUpMode);
    document.getElementById("auth-btn").textContent = signUpMode ? "Sign up" : "Sign in";
    document.getElementById("auth-switch").textContent =
        signUpMode ? "Already have an account? Sign in" : "New here? Create an account";
}

async function handleAuth() {
    const username = document.getElementById("user").value.trim();
    const password = document.getElementById("pass").value;

    if (!username || !password) return showError("Please enter username and password.");
    if (signUpMode && password !== document.getElementById("confirm").value) {
        return showError("Passwords do not match.");
    }

    try {
        const response = await fetch(`${API}/${signUpMode ? "signup" : "signin"}`, {
            method: "POST",
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify({ username, password })
        });
        const data = await response.json();
        if (!response.ok) return showError(data.error);

        sessionStorage.setItem("token", data.token);
        showApp();
    } catch (error) {
        showError("Server is not running. Start app.py and try again.");
    }
}

function authHeader() {
    return { "Authorization": `Bearer ${sessionStorage.getItem("token")}` };
}

function showApp() {
    showError("");
    ["user", "pass", "confirm"].forEach(id => document.getElementById(id).value = "");
    document.getElementById("login-page").classList.add("hidden");
    document.getElementById("main-app").classList.remove("hidden");
    loadDashboard();
    loadAwareness();
}

function showLogin() {
    sessionStorage.removeItem("token");
    selectedSector = "";
    document.getElementById("urlInput").value = "";
    document.getElementById("result-display").className = "hidden";
    document.getElementById("main-app").classList.add("hidden");
    document.getElementById("login-page").classList.remove("hidden");
    showSection("home");
}

async function logout() {
    try {
        await fetch(`${API}/signout`, { method: "POST", headers: authHeader() });
    } finally {
        showLogin();
    }
}

function showSection(id) {
    document.querySelectorAll(".content-section").forEach(section => section.classList.add("hidden"));
    document.getElementById(`${id}-sec`).classList.remove("hidden");
    document.querySelectorAll(".nav-item").forEach(item => item.classList.remove("active"));
    document.getElementById(`${id}-nav`)?.classList.add("active");

    if (id === "dashboard") {
        loadDashboard();
    }
    if (id === "awareness") {
        loadAwareness();
    }
}

function openScanner(sector) {
    selectedSector = sector;
    document.getElementById("active-sector").textContent = titleCase(sector);
    renderTrustedSites(sector);
    showSection("verify");
}

function renderTrustedSites(sector) {
    const wrapper = document.getElementById("trusted-sites");
    const sites = trustedSites[sector] || [];

    wrapper.innerHTML = sites
        .map(site => `
            <a class="trusted-card" href="${site.url}" target="_blank" rel="noopener noreferrer">
                <span>${site.name}</span>
                <small>${site.url.replace("https://", "")}</small>
            </a>
        `)
        .join("");
}

// Stops a pasted URL from being run as HTML
function escapeHtml(value) {
    return String(value).replace(/[&<>"']/g, c => `&#${c.charCodeAt(0)};`);
}

function verdictClass(verdict) {
    if (verdict === "Safe") return "safe";
    if (verdict === "Phishing") return "phishing";
    return "suspicious";
}

async function runScan() {
    const url = document.getElementById("urlInput").value.trim();
    const result = document.getElementById("result-display");

    if (!selectedSector) {
        alert("Please choose a domain first.");
        showSection("home");
        return;
    }

    if (!url) {
        alert("Enter a URL to scan.");
        return;
    }

    result.className = "result-card loading";
    result.innerHTML = "<strong>Scanning link...</strong><span>Checking domain, brand patterns, TLD, and URL structure.</span>";

    try {
        const response = await fetch(`${API}/scan`, {
            method: "POST",
            headers: { "Content-Type": "application/json", ...authHeader() },
            body: JSON.stringify({ url, sector: selectedSector })
        });

        if (response.status === 401) return showLogin();
        if (!response.ok) {
            throw new Error("Server error");
        }

        const data = await response.json();
        const className = verdictClass(data.verdict);
        const official = data.official_url
            ? `<a class="official-link" href="${data.official_url}" target="_blank" rel="noopener noreferrer">Open genuine website</a>`
            : "";

        result.className = `result-card ${className}`;
        result.innerHTML = `
            <div class="result-top">
                <span class="verdict-pill">${data.verdict}</span>
                <strong>${data.score}% risk score</strong>
            </div>
            <p class="checked-url">${escapeHtml(data.checked_url || url)}</p>
            ${data.ml_probability == null ? "" : `<p>ML phishing estimate: <strong>${data.ml_probability}%</strong></p>`}
            <ul>
                ${data.reasons.map(reason => `<li>${escapeHtml(reason)}</li>`).join("")}
            </ul>
            ${official}
        `;
        document.getElementById("urlInput").value = "";
        loadDashboard();
    } catch (error) {
        result.className = "result-card phishing";
        result.innerHTML = `
            <div class="result-top">
                <span class="verdict-pill">Server Error</span>
                <strong>Could not scan</strong>
            </div>
            <ul>
                <li>Flask backend is not running on http://127.0.0.1:5000</li>
                <li>Start the server and scan again</li>
            </ul>
        `;
    }
}

async function loadDashboard() {
    const list = document.getElementById("history-list");
    if (!list) return;

    try {
        const response = await fetch(`${API}/history`, { headers: authHeader() });
        if (response.status === 401) return showLogin();
        const history = await response.json();
        const safe = history.filter(item => item.verdict === "Safe").length;
        const suspicious = history.filter(item => item.verdict === "Suspicious").length;
        const phishing = history.filter(item => item.verdict === "Phishing").length;

        document.getElementById("total-scans").textContent = history.length;
        document.getElementById("safe-scans").textContent = safe;
        document.getElementById("suspicious-scans").textContent = suspicious;
        document.getElementById("phishing-scans").textContent = phishing;

        if (!history.length) {
            list.innerHTML = `<p class="empty-state">No links scanned yet.</p>`;
            return;
        }

        list.innerHTML = history.map(item => `
            <div class="history-row">
                <div>
                    <strong>${escapeHtml(item.url)}</strong>
                    <small>${item.time} | ${escapeHtml(titleCase(item.sector))}</small>
                </div>
                <span class="history-badge ${verdictClass(item.verdict)}">${item.verdict} · ${item.score}%</span>
            </div>
        `).join("");
    } catch (error) {
        list.innerHTML = `<p class="empty-state">Start the Flask backend to load dashboard data.</p>`;
    }
}

async function loadAwareness() {
    const wrapper = document.getElementById("awareness-list");
    if (!wrapper) return;

    try {
        const response = await fetch(`${API}/awareness`);
        const data = await response.json();
        wrapper.innerHTML = data.tips.map((tip, index) => `
            <article class="awareness-card">
                <span>${String(index + 1).padStart(2, "0")}</span>
                <p>${tip}</p>
            </article>
        `).join("");
    } catch (error) {
        wrapper.innerHTML = `
            <article class="awareness-card">
                <span>01</span>
                <p>Check the exact domain before entering private information.</p>
            </article>
        `;
    }
}

// Stay signed in after a page refresh
if (sessionStorage.getItem("token")) showApp();