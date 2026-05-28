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

function handleLogin() {
    const user = document.getElementById("user").value.trim();
    const pass = document.getElementById("pass").value.trim();
    const error = document.getElementById("login-error");

    if (!user || !pass) {
        error.classList.remove("hidden");
        return;
    }

    error.classList.add("hidden");
    document.getElementById("login-page").classList.add("hidden");
    document.getElementById("main-app").classList.remove("hidden");
    loadDashboard();
    loadAwareness();
}

function logout() {
    selectedSector = "";
    document.getElementById("user").value = "";
    document.getElementById("pass").value = "";
    document.getElementById("urlInput").value = "";
    document.getElementById("result-display").classList.add("hidden");
    document.getElementById("main-app").classList.add("hidden");
    document.getElementById("login-page").classList.remove("hidden");
    showSection("home");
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
        const response = await fetch("http://127.0.0.1:5000/scan", {
            method: "POST",
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify({ url, sector: selectedSector })
        });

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
            <p class="checked-url">${data.checked_url || url}</p>
            <ul>
                ${data.reasons.map(reason => `<li>${reason}</li>`).join("")}
            </ul>
            ${official}
        `;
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
        const response = await fetch("http://127.0.0.1:5000/history");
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
                    <strong>${item.url}</strong>
                    <small>${item.time} | ${titleCase(item.sector)}</small>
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
        const response = await fetch("http://127.0.0.1:5000/awareness");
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
