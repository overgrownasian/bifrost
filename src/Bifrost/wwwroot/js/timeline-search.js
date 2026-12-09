(() => {
    "use strict";
    const indexed = new WeakMap();
    function textOf(event) {
        if (indexed.has(event)) return indexed.get(event);
        const values = [];
        for (const record of [event, ...(event.sourceRecords || [])]) {
            values.push(record.title, record.summary, record.provider, record.source, record.source?.replaceAll("_", " "),
                record.source === "microsoft_graph" ? "Microsoft Graph" : record.source === "iboss_api" ? "iboss API" : "Adlumin",
                record.account, record.severity, record.kindLabel, record.id, record.timestamp,
                ...(record.ips || []), ...(record.devices || []), ...(record.urlActivity?.urls || []), record.urlActivity?.outcome);
            for (const fact of record.facts || []) values.push(fact.label, fact.value);
            const pending = [record.raw];
            while (pending.length) {
                const value = pending.pop();
                if (value === null || value === undefined) continue;
                if (Array.isArray(value)) { for (const child of value) pending.push(child); }
                else if (typeof value === "object") {
                    // Property names such as blocked:false must not turn allowed requests into "blocked" matches.
                    for (const child of Object.values(value)) pending.push(child);
                } else values.push(String(value));
            }
        }
        const text = values.filter(value => value !== undefined && value !== null).join("\n").toLowerCase();
        indexed.set(event, text);
        return text;
    }

    function compile(query) {
        if (query.length > 2048) throw new SyntaxError("Use at most 2,048 characters.");
        const tokens = [];
        for (let i = 0; i < query.length;) {
            if (/\s/.test(query[i])) { i++; continue; }
            if (tokens.length >= 128) throw new SyntaxError("Use at most 128 search terms and operators.");
            const character = query[i++];
            if (character === "(" || character === ")") tokens.push({ type: character });
            else if (character === '"') {
                let value = "", closed = false;
                while (i < query.length) {
                    const next = query[i++];
                    if (next === '"') { closed = true; break; }
                    if (next === "\\" && (query[i] === '"' || query[i] === "\\")) value += query[i++];
                    else value += next;
                }
                if (!closed) throw new SyntaxError("Close the quoted phrase with a double quote.");
                if (!value.trim()) throw new SyntaxError("Quoted phrases cannot be empty.");
                tokens.push({ type: "term", value: value.toLowerCase() });
            } else {
                let value = character;
                while (i < query.length && !/[\s()"]/.test(query[i])) value += query[i++];
                const operator = value.toUpperCase();
                tokens.push(["AND", "OR", "NOT"].includes(operator) ? { type: operator } : { type: "term", value: value.toLowerCase() });
            }
        }
        if (!tokens.length) return () => true;
        let position = 0;
        const peek = () => tokens[position]?.type;
        function unary() {
            const token = tokens[position++];
            if (!token) throw new SyntaxError("Add a search term after the operator.");
            if (token.type === "NOT") { const match = unary(); return text => !match(text); }
            if (token.type === "(") {
                const match = or();
                if (peek() !== ")") throw new SyntaxError("Close the group with a closing parenthesis.");
                position++;
                return match;
            }
            if (token.type !== "term") throw new SyntaxError("Add a search term before '" + token.type + "'.");
            return text => text.includes(token.value);
        }
        function and() {
            const terms = [unary()];
            while (peek() && peek() !== ")" && peek() !== "OR") {
                if (peek() === "AND") position++;
                terms.push(unary());
            }
            return text => terms.every(match => match(text));
        }
        function or() {
            const alternatives = [and()];
            while (peek() === "OR") { position++; alternatives.push(and()); }
            return text => alternatives.some(match => match(text));
        }
        const match = or();
        if (position !== tokens.length) throw new SyntaxError("Unexpected closing parenthesis.");
        return event => match(textOf(event));
    }
    window.BifrostTimelineSearch = { compile };
})();
