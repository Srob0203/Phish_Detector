function escapeHtml(text) {
    return String(text)
        .replace(/&/g, "&amp;")
        .replace(/</g, "&lt;")
        .replace(/>/g, "&gt;")
        .replace(/"/g, "&quot;");
}

async function analyzeEmail() {
    const fileInput = document.getElementById("emailFile");
    const emailText = document.getElementById("emailInput").value;
    const resultsDiv = document.getElementById("results");

    let response;
    if (fileInput.files && fileInput.files.length > 0) {
        const formData = new FormData();
        formData.append("file", fileInput.files[0]);
        response = await fetch("/analyze", {
            method: "POST",
            body: formData
        });
    } else {
        response = await fetch("/analyze", {
            method: "POST",
            headers: {
                "Content-Type": "application/json"
            },
            body: JSON.stringify({ email: emailText })
        });
    }

    const data = await response.json();

    if (!response.ok || data.error) {
        resultsDiv.innerHTML = `<p class="error">${escapeHtml(data.error || "Failed to analyze email.")}</p>`;
        return;
    }

    const likelihoodClass = `level-${escapeHtml(data.likelihood.toLowerCase())}`;
    const maxScore = data.max_score || 100;

    const checksHtml = data.results.map(check => {
        const status = check.flagged ? check.severity.toUpperCase() : "OK";
        const statusClass = check.flagged ? `level-${escapeHtml(check.severity)}` : "level-ok";
        const reasons = check.reasons && check.reasons.length > 0
            ? check.reasons.map(r => `<li>${escapeHtml(r)}</li>`).join("")
            : "<li>No issues found.</li>";

        return `
            <div class="check-card">
                <div class="check-header">
                    <span class="badge ${statusClass}">${escapeHtml(status)}</span>
                    <strong>${escapeHtml(check.name)}</strong>
                </div>
                <ul>${reasons}</ul>
            </div>
        `;
    }).join("");

    resultsDiv.innerHTML = `
        <h2>Analysis Results</h2>
        <p class="summary">
            Phishing Likelihood:
            <span class="badge ${likelihoodClass}">${escapeHtml(data.likelihood.toUpperCase())}</span>
            (Score: ${escapeHtml(data.score)}/${escapeHtml(maxScore)})
        </p>
        ${checksHtml}
    `;
}
