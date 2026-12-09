(() => {
    "use strict";
    const dateFormat = new Intl.DateTimeFormat(undefined, { dateStyle: "medium", timeStyle: "long" });
    const note = "Results are reported by the headers; signatures are not reverified. Hop times use the reporting servers' clocks.";
    function decoded(value) {
        // Adjacent RFC 2047 words can split a display name or subject across folded lines.
        return value.replace(/(\?=)\s+(?==\?)/g, "$1").replace(/=\?([^?\s]+)\?([bq])\?([^?]*)\?=/gi, (word, charset, kind, content) => {
            try {
                let bytes;
                if (kind.toLowerCase() === "b") bytes = Uint8Array.from(atob(content), char => char.charCodeAt(0));
                else {
                    if (/=(?![0-9a-f]{2})/i.test(content)) return word;
                    bytes = Uint8Array.from(content.replace(/_/g, " ").replace(/=([0-9a-f]{2})/gi, (_, hex) => String.fromCharCode(parseInt(hex, 16))), char => char.charCodeAt(0));
                }
                return new TextDecoder(charset, { fatal: true }).decode(bytes);
            } catch { return word; }
        });
    }
    // Keep character positions while hiding quoted strings and nested comments from token matching.
    function visible(value) {
        let depth = 0, quoted = false, escaped = false, result = "";
        for (const char of value) {
            if (escaped) { result += " ".repeat(char.length); escaped = false; continue; }
            if ((depth || quoted) && char === "\\") { escaped = true; result += " "; continue; }
            if (!quoted && char === "(") { depth++; result += " "; continue; }
            if (depth && char === ")") { depth--; result += " "; continue; }
            if (!depth && char === '"') { quoted = !quoted; result += " "; continue; }
            result += depth || quoted ? " ".repeat(char.length) : char;
        }
        return result;
    }
    function segments(value) {
        const masked = visible(value), parts = []; let start = 0;
        for (let i = 0; i < masked.length; i++) if (masked[i] === ";") { parts.push(value.slice(start, i).trim()); start = i + 1; }
        parts.push(value.slice(start).trim()); return parts.filter(Boolean);
    }
    function timestamp(value) {
        const clean = visible(value).trim();
        // Never interpret a missing zone in the investigator's local timezone.
        if (!/(?:[+-]\d{4}|UT|UTC|GMT|[ECMP][SD]T|Z)$/i.test(clean)) return null;
        const date = Date.parse(clean); return Number.isFinite(date) ? date : null;
    }
    function duration(milliseconds) {
        let seconds = Math.round(Math.abs(milliseconds) / 1000);
        const hours = Math.floor(seconds / 3600); seconds %= 3600;
        const minutes = Math.floor(seconds / 60); seconds %= 60;
        return (milliseconds < 0 ? "−" : "") + [hours ? hours + "h" : "", minutes ? minutes + "m" : "", seconds || (!hours && !minutes) ? seconds + "s" : ""].filter(Boolean).join(" ");
    }
    function hop(value) {
        const masked = visible(value), boundary = masked.lastIndexOf(";");
        const route = boundary < 0 ? masked : masked.slice(0, boundary);
        const tokens = [...route.matchAll(/\b(from|by|with|via|id|for)\s+/gi)], fields = {};
        tokens.forEach((match, index) => {
            const key = match[1].toLowerCase();
            if (!fields[key]) fields[key] = value.slice(match.index + match[0].length, tokens[index + 1]?.index ?? route.length).trim();
        });
        return { ...fields, timestamp: boundary < 0 ? null : timestamp(value.slice(boundary + 1)) };
    }
    function parse(raw) {
        if (raw.length > 256 * 1024) throw Error("Headers exceed the 256 KB analysis limit.");
        const headers = [], warnings = []; let last, malformed = 0;
        for (const line of raw.replace(/\r\n?/g, "\n").split("\n")) {
            if (!line.length) break;
            if (/^[ \t]/.test(line) && last) { last.value += " " + line.trim(); continue; }
            const field = /^([\x21-\x39\x3b-\x7e]+):[ \t]*(.*)$/.exec(line);
            if (!field) { malformed++; last = null; continue; }
            last = { name: field[1], value: field[2], key: field[1].toLowerCase() }; headers.push(last);
        }
        if (malformed) warnings.push(malformed + " malformed header lines could not be parsed; inspect Raw Headers.");
        if (!headers.length) warnings.push("No recognizable header fields in this copy.");
        const sections = [], add = (title, columns, rows) => { if (rows.length) sections.push({ title, columns, rows }); };
        const summary = [];
        for (const name of ["Subject", "From", "To", "Cc", "Reply-To", "Return-Path", "Message-ID", "Date"]) {
            for (const header of headers.filter(item => item.key === name.toLowerCase())) {
                const time = name === "Date" ? timestamp(header.value) : null;
                summary.push([name, time === null ? decoded(header.value) : dateFormat.format(time)]);
            }
        }
        const hops = headers.filter(header => header.key === "received").map(header => hop(header.value)).reverse();
        const hopRows = hops.map((item, index) => {
            const previous = hops[index - 1];
            const delta = index && previous.timestamp !== null && item.timestamp !== null ? item.timestamp - previous.timestamp : null;
            return [String(index + 1), item.from || "Not reported", item.by || "Not reported", item.timestamp === null ? "Unknown" : dateFormat.format(item.timestamp),
                !index ? "—" : delta === null ? "Unknown" : duration(delta) + (delta < 0 ? " (clock skew)" : ""), item.with || "Not reported"];
        });
        if (hops.length) {
            summary.push(["Received hops", String(hops.length)]);
            const valid = hops.every(item => item.timestamp !== null), span = valid ? hops.at(-1).timestamp - hops[0].timestamp : null;
            summary.push(["First to last recorded hop", span === null ? "Unknown — missing timestamps" : duration(span) + (span < 0 ? " (clock skew)" : "")]);
            if (!valid) warnings.push("Some hops have no usable timestamp; their delays are unknown.");
            if (hops.some((item, index) => index && item.timestamp !== null && hops[index - 1].timestamp !== null && item.timestamp < hops[index - 1].timestamp))
                warnings.push("Negative hop delays indicate clock skew or inconsistent headers.");
        } else warnings.push("No Received headers were recorded for this copy.");
        add("Message summary", ["Field", "Value"], summary);
        add("Received hops · oldest first", ["Hop", "From", "By", "Received (local)", "Delay", "Protocol"], hopRows);
        const authentication = [];
        for (const header of headers) {
            if (header.key === "received-spf") {
                const result = /^(\S+)(.*)$/.exec(header.value);
                if (result) authentication.push([header.name, "SPF", result[1], result[2].trim()]);
            }
            if (!["authentication-results", "arc-authentication-results"].includes(header.key)) continue;
            const parts = segments(header.value); let reporter = header.name;
            if (header.key.startsWith("arc-") && /^i\s*=\s*\d+$/i.test(parts[0] || "")) reporter += " (" + parts.shift() + ")";
            if (parts.length && !/^[a-z][\w-]*(?:\/\d+)?\s*=/i.test(visible(parts[0]))) reporter += " · " + parts.shift();
            for (const part of parts) {
                const match = /^\s*([a-z][\w-]*)(?:\/\d+)?\s*=\s*([a-z][\w-]*)/i.exec(visible(part));
                if (match) authentication.push([reporter, match[1].toUpperCase(), match[2].toLowerCase(), part.slice(match[0].length).trim()]);
            }
        }
        add("Authentication results", ["Reported by", "Method", "Result", "Details"], authentication);
        if (!authentication.length) warnings.push("No authentication results were reported.");
        const labels = { SCL: "Spam confidence level", BCL: "Bulk complaint level", PCL: "Phishing confidence level", CAT: "Threat category", SFV: "Filtering verdict", CIP: "Connecting IP", CTRY: "Source country", LANG: "Language", PTR: "Reverse DNS", H: "HELO", DIR: "Direction", SFTY: "Safety indicator", IPV: "IP filtering verdict" };
        const diagnostics = [];
        for (const header of headers.filter(item => ["x-forefront-antispam-report", "x-microsoft-antispam", "x-microsoft-antispam-report"].includes(item.key))) {
            for (const part of segments(header.value)) {
                const match = /^([^:]+):(.*)$/.exec(part);
                if (match) { const field = match[1].trim(); diagnostics.push([header.name, field + (labels[field.toUpperCase()] ? " · " + labels[field.toUpperCase()] : ""), match[2].trim()]); }
            }
        }
        for (const header of headers.filter(item => /^(x-spam-|x-ms-exchange-organization-(scl|pcl|authas)$)/.test(item.key))) diagnostics.push([header.name, "Reported value", header.value]);
        add("Spam and filtering diagnostics", ["Header", "Field", "Value"], diagnostics);
        add("All header fields", ["Header", "Value"], headers.map(header => [header.name, decoded(header.value)]));
        return { sections, warnings, note, count: headers.length };
    }
    function render(analysis, container) {
        container.replaceChildren();
        const node = (tag, text, parent) => { const item = document.createElement(tag); item.textContent = text; parent.append(item); return item; };
        node("p", analysis.note, container).className = "email-role-note";
        for (const warning of analysis.warnings) node("p", warning, container).className = "warning-text";
        for (const section of analysis.sections) {
            const wrapper = document.createElement("div"); wrapper.className = "email-header-table"; container.append(wrapper);
            const table = document.createElement("table"); wrapper.append(table);
            node("caption", section.title, table);
            const head = document.createElement("thead"), row = document.createElement("tr"); table.append(head); head.append(row);
            for (const column of section.columns) node("th", column, row).setAttribute("scope", "col");
            const body = document.createElement("tbody"); table.append(body);
            for (const values of section.rows) {
                const line = document.createElement("tr"); body.append(line);
                values.forEach((value, index) => {
                    const cell = node("td", value, line);
                    if (section.columns[index] === "Result") cell.className = value === "pass" ? "header-result-pass" : /fail|error/.test(value) ? "warning-text" : "";
                    if (value.includes("(clock skew)")) cell.className = "warning-text";
                });
            }
        }
    }
    function clipboard(analysis, source) {
        const escape = value => String(value).replace(/[&<>"']/g, char => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" })[char]);
        const cellStyle = "border:1px solid #9aa7b0;padding:7px;text-align:left;vertical-align:top;white-space:pre-wrap;overflow-wrap:anywhere";
        let html = '<div style="font:13px Arial,sans-serif;color:#17212b;background:white"><h2>Parsed email headers</h2><p>' + escape(source) + "</p><p>" + escape(analysis.note) + "</p>";
        let text = "Parsed email headers\n" + source + "\n" + analysis.note + "\n";
        for (const warning of analysis.warnings) { html += "<p>" + escape(warning) + "</p>"; text += warning + "\n"; }
        for (const section of analysis.sections) {
            html += '<h3>' + escape(section.title) + '</h3><table style="border-collapse:collapse;width:100%;margin-bottom:16px"><thead><tr>' + section.columns.map(column => '<th scope="col" style="' + cellStyle + ';background:#e7edf2">' + escape(column) + "</th>").join("") + "</tr></thead><tbody>";
            text += "\n" + section.title + "\n" + section.columns.join("\t") + "\n";
            for (const row of section.rows) {
                html += "<tr>" + row.map(value => '<td style="' + cellStyle + '">' + escape(value) + "</td>").join("") + "</tr>";
                text += row.map(value => value.replace(/[\r\n\t]+/g, " ")).join("\t") + "\n";
            }
            html += "</tbody></table>";
        }
        return { html: html + "</div>", text };
    }
    window.BifrostHeaderAnalysis = { parse, render, clipboard };
})();
