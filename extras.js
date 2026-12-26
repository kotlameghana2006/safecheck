document.getElementById("verify-sec").insertAdjacentHTML("beforeend", `
    <button class="ghost-btn" id="report-btn">Report wrong result</button>
    <div class="scan-box">
        <label for="message">Or paste a whole SMS / email</label>
        <textarea id="message" rows="4"></textarea>
        <button class="primary-btn" id="message-btn">Check message</button>
        <div id="message-result"></div>
        <label for="qr">Or upload a QR code image</label>
        <input type="file" id="qr" accept="image/*">
    </div>`);

const byId = id => document.getElementById(id);

async function post(path, body) {
    const response = await fetch(`${API}${path}`, {
        method: "POST",
        headers: { "Content-Type": "application/json", ...authHeader() },
        body: JSON.stringify(body)
    });
    if (response.status === 401) showLogin();
    if (!response.ok) throw new Error("Request failed");
    return response.json();
}

byId("message-btn").onclick = async () => {
    const out = byId("message-result");
    try {
        const data = await post("/scan-message", { message: byId("message").value });
        const links = data.links.map(l => `<li>${escapeHtml(l.url)}: <strong>${l.verdict}</strong></li>`).join("");
        out.innerHTML = `<ul>${links || "<li>No links found</li>"}</ul>
            <p>Urgent words: ${data.urgent_words.join(", ") || "none"}</p>`;
    } catch (error) {
        out.textContent = "Could not check the message.";
    }
};

byId("report-btn").onclick = async () => {
    const url = document.querySelector("#result-display .checked-url")?.textContent;
    if (!url) return alert("Scan a link first.");
    try {
        await post("/report", { url, verdict: document.querySelector(".verdict-pill").textContent });
        alert("Thanks, the report was saved.");
    } catch (error) {
        alert("Could not save the report.");
    }
};

// QR: read the link and put it in the box; the user then presses Scan Now
byId("qr").onchange = async event => {
    if (!event.target.files[0]) return;
    const image = await createImageBitmap(event.target.files[0]);
    const canvas = document.createElement("canvas");
    canvas.width = image.width;
    canvas.height = image.height;
    const context = canvas.getContext("2d");
    context.drawImage(image, 0, 0);
    const pixels = context.getImageData(0, 0, image.width, image.height);
    const code = jsQR(pixels.data, image.width, image.height);
    if (code) byId("urlInput").value = code.data;
    else alert("No QR code found.");
};

// Links sent by the browser extension arrive as ?url=...
const shared = new URLSearchParams(location.search).get("url");
if (shared) byId("urlInput").value = shared;
