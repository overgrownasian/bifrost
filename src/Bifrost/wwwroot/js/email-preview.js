(() => {
    "use strict";
    const content = document.getElementById("email-html-content");
    const allowed = new Set("a b strong em i u s strike small big sub sup span div p br hr h1 h2 h3 h4 h5 h6 pre code ul ol li dl dt dd blockquote table caption colgroup col thead tbody tfoot tr td th font center img".split(" "));
    const dropped = new Set("script style iframe frame object embed link meta base form input button textarea select option video audio source track svg math template noscript".split(" "));
    const attributes = new Set("colspan rowspan width height align valign border cellpadding cellspacing bgcolor color size face dir title".split(" "));
    const styles = new Set("color background-color font-family font-size font-style font-weight line-height letter-spacing text-align text-decoration text-transform white-space word-break overflow-wrap vertical-align padding padding-top padding-right padding-bottom padding-left margin margin-top margin-right margin-bottom margin-left border border-top border-right border-bottom border-left border-color border-style border-width border-collapse border-spacing border-radius width height min-width max-width min-height max-height display".split(" "));
    function safeContent(html) {
        // Template contents are inert: even image URLs are not fetched during parsing.
        const template = document.createElement("template"); template.innerHTML = html;
        let count = 0;
        function clean(node, depth) {
            if (++count > 20000 || depth > 100) throw Error("The HTML structure is too large to preview. Use Text email.");
            if (node.nodeType === 3) return document.createTextNode(node.textContent);
            if (node.nodeType !== 1 || node.namespaceURI !== "http://www.w3.org/1999/xhtml") return document.createDocumentFragment();
            const tag = node.localName;
            if (dropped.has(tag)) return document.createDocumentFragment();
            const result = allowed.has(tag) ? document.createElement(tag === "a" || tag === "img" ? "span" : tag) : document.createDocumentFragment();
            if (tag === "img") {
                result.textContent = node.getAttribute("alt") ? "[Image: " + node.getAttribute("alt") + "]" : "[Image not loaded]";
                result.className = "blocked-email-image"; return result;
            }
            if (result.nodeType === 1) {
                for (const attribute of node.attributes) if (attributes.has(attribute.name)) result.setAttribute(attribute.name, attribute.value);
                for (const property of styles) {
                    const value = node.style.getPropertyValue(property);
                    if (value && !/url\s*\(|expression\s*\(|@|\\/i.test(value)) result.style.setProperty(property, value);
                }
                if (tag === "a") { result.style.textDecoration = "underline"; result.title = "Link disabled" + (node.getAttribute("href") ? ": " + node.getAttribute("href") : ""); }
            }
            for (const child of node.childNodes) result.append(clean(child, depth + 1));
            return result;
        }
        const result = document.createDocumentFragment();
        for (const child of template.content.childNodes) result.append(clean(child, 0));
        return result;
    }
    window.addEventListener("message", event => {
        if (event.source !== window.parent || event.origin !== window.location.origin || event.data?.type !== "bifrost-email-preview") return;
        content.replaceChildren();
        try {
            if (typeof event.data.html !== "string" || event.data.html.length > 1024 * 1024) throw Error("HTML preview is unavailable or exceeds the display limit.");
            content.append(safeContent(event.data.html));
        } catch (error) { content.textContent = error.message; }
    });
})();
