// Manual browser fixture; keep this outside the CI *.checks.cjs glob.
// Open the printed local URL in a browser; assertions run against its real DOM.
const http = require("node:http"), fs = require("node:fs"), path = require("node:path");
const root = path.resolve(__dirname, "..");
const files = new Map([
    ["/", ["tests/collapsible-sections.html", "text/html"]],
    ["/checks.js", ["tests/collapsible-sections.browser.js", "text/javascript"]],
    ["/layout", ["tests/dashboard-layout.html", "text/html"]],
    ["/layout-fixture.js", ["tests/dashboard-layout.fixture.js", "text/javascript"]],
    ["/layout-checks.js", ["tests/dashboard-layout.browser.js", "text/javascript"]],
    ["/js/view-preferences.js", ["src/Bifrost/wwwroot/js/view-preferences.js", "text/javascript"]],
    ["/js/dashboard-layout.js", ["src/Bifrost/wwwroot/js/dashboard-layout.js", "text/javascript"]],
    ["/css/dashboard-layout.css", ["src/Bifrost/wwwroot/css/dashboard-layout.css", "text/css"]],
    ["/css/site.css", ["src/Bifrost/wwwroot/css/site.css", "text/css"]],
    ["/js/collapsible-sections.js", ["src/Bifrost/wwwroot/js/collapsible-sections.js", "text/javascript"]],
    ["/css/collapsible-sections.css", ["src/Bifrost/wwwroot/css/collapsible-sections.css", "text/css"]]
]);
const server = http.createServer(async (request, response) => {
    if (request.method === "POST" && request.url === "/result") {
        let body = "";
        for await (const chunk of request) { body += chunk; if (body.length > 32768) { response.writeHead(413).end(); return; } }
        try {
            const result = JSON.parse(body);
            for (const line of result.results) console.log(line);
            console.log(result.passed ? result.results.length + " browser checks passed." : "FAILED: " + result.error);
            response.end("Recorded"); server.close(); clearTimeout(timeout); process.exitCode = result.passed ? 0 : 1;
        } catch { response.writeHead(400).end(); }
        return;
    }
    const file = request.method === "GET" && files.get(request.url);
    if (!file) { response.writeHead(404).end(); return; }
    response.writeHead(200, { "Content-Type": file[1], "Cache-Control": "no-store" }); response.end(fs.readFileSync(path.join(root, file[0])));
});
const timeout = setTimeout(() => { console.error("No browser result within five minutes."); server.close(); process.exitCode = 1; }, 300000);
server.listen(5194, "127.0.0.1", () => console.log("Open http://127.0.0.1:5194/ for collapse regression checks."));
