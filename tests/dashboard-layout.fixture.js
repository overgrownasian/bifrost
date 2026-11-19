(() => {
    const originalFetch = window.fetch.bind(window);
    window.layoutFixture = { requests: [], fail: false, saved: { widgets: [{ id: "inspector", width: 12, height: 360 }],
        collapsed: { "widget:user-behavior": true, "widget:sign-in-logs": false } }, originalFetch };
    window.fetch = async (url, options = {}) => {
        if (!url.startsWith("/ViewPreferences")) return originalFetch(url, options);
        if (options.method === "POST") {
            const body = JSON.parse(options.body); window.layoutFixture.requests.push({ body, headers: options.headers });
            if (window.layoutFixture.fail) return new Response("Unavailable", { status: 503 });
            window.layoutFixture.saved = body;
            return new Response('{"saved":true}', { headers: { "content-type": "application/json" } });
        }
        return new Response(JSON.stringify(window.layoutFixture.saved), { headers: { "content-type": "application/json" } });
    };
})();
