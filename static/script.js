async function analyzeEmail() {

    const email = document.getElementById("emailInput").value;

    const response = await fetch("/analyze", {
        method: "POST",
        headers: {
            "Content-Type": "application/json"
        },
        body: JSON.stringify({ email: email })
    });

    const results = await response.json();

    document.getElementById("results").innerHTML = `
        <h2>Analysis Results</h2>
        <p>Return Path: ${results.return_path}</p>
        <p>Urgency Indicators: ${results.urgency.join(", ") || "None"}</p>
        <p>Reply-To Analysis: ${results.reply_to.status}</p>
    `;
}