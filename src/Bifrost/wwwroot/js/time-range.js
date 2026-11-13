(() => {
    "use strict";
    const day = 86400000;
    const localValue = date => {
        const pad = value => String(value).padStart(2, "0");
        return String(date.getFullYear()).padStart(4, "0") + "-" + pad(date.getMonth() + 1) + "-" + pad(date.getDate()) + "T" + pad(date.getHours()) + ":" + pad(date.getMinutes());
    };
    function candidates(value) {
        if (!/^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}$/.test(value) || value.startsWith("0000")) return [];
        const wall = Date.parse(value + "Z");
        if (!Number.isFinite(wall)) return [];
        // Adjacent offsets expose repeated local times without silently picking a DST occurrence.
        const offsets = new Set();
        for (let hours = -36; hours <= 36; hours += 6) offsets.add(new Date(wall + hours * 3600000).getTimezoneOffset());
        return [...offsets].map(offset => new Date(wall + offset * 60000)).filter(date => localValue(date) === value).sort((a, b) => a - b);
    }
    function rangeError(start, end, historyDays, now = new Date()) {
        if (!(start < end)) return "End must be after start.";
        if (end - start > 7 * day) return "Choose a window of up to seven days per query.";
        if (end > new Date(now.getTime() + 60000)) return "The time range cannot end in the future.";
        if (historyDays && start < new Date(now.getTime() - historyDays * day)) return "Choose dates within the last " + historyDays + " days.";
        return "";
    }
    function bind(form, prefix) {
        const $ = name => document.getElementById(prefix + "-" + name);
        const hours = $("hours"), range = $("range"), start = $("start-local"), end = $("end-local");
        const startUtc = $("start-utc"), endUtc = $("end-utc"), first = $("start-occurrence"), last = $("end-occurrence");
        const historyDays = Number(range.dataset.historyDays) || null;
        const zone = Intl.DateTimeFormat().resolvedOptions().timeZone;
        $("time-zone").textContent = zone || "your browser's time zone";
        hours.querySelector('option[value="0"]').disabled = false;
        if (hours.dataset.hours !== undefined) hours.value = hours.dataset.hours;
        let busy = false, previousHours = Number(hours.value) || 24;
        function offsetLabel(date) {
            const offset = -date.getTimezoneOffset(), total = Math.abs(offset);
            return "UTC" + (offset >= 0 ? "+" : "−") + String(Math.floor(total / 60)).padStart(2, "0") + ":" + String(total % 60).padStart(2, "0");
        }
        function resolve(input, choice, saved) {
            const options = candidates(input.value), previous = Number(choice.value) || 0;
            choice.replaceChildren(...options.map((date, index) => new Option((index ? "Second" : "First") + " occurrence (" + offsetLabel(date) + ")", index)));
            const savedIndex = saved ? options.findIndex(date => date.getTime() === Date.parse(saved)) : -1;
            choice.value = String(savedIndex >= 0 ? savedIndex : Math.min(previous, Math.max(0, options.length - 1)));
            choice.hidden = options.length < 2;
            choice.disabled = busy || options.length < 2;
            input.setCustomValidity(options.length ? "" : input.value ? "This local time does not exist or is invalid. Choose another time." : "Choose a date and time.");
            return options[Number(choice.value) || 0];
        }
        function validate(savedStart, savedEnd) {
            if (hours.value !== "0") { start.setCustomValidity(""); end.setCustomValidity(""); return null; }
            const from = resolve(start, first, savedStart), to = resolve(end, last, savedEnd);
            if (!from || !to) return null;
            const error = rangeError(from, to, historyDays);
            end.setCustomValidity(error);
            if (error) return null;
            startUtc.value = from.toISOString(); endUtc.value = to.toISOString();
            return { start: from, end: to };
        }
        function show() {
            const custom = hours.value === "0";
            range.hidden = !custom; range.disabled = busy || !custom;
            start.required = end.required = custom;
            if (!custom) previousHours = Number(hours.value) || 24;
            if (custom && (!start.value || !end.value)) {
                const finish = new Date(); finish.setSeconds(0, 0);
                start.value ||= localValue(new Date(finish.getTime() - previousHours * 3600000));
                end.value ||= localValue(finish);
            }
            validate();
        }
        for (const [input, hidden] of [[start, startUtc], [end, endUtc]])
            if (hidden.value && Number.isFinite(Date.parse(hidden.value))) input.value = localValue(new Date(hidden.value));
        const savedStart = startUtc.value, savedEnd = endUtc.value;
        show(); validate(savedStart, savedEnd);
        hours.addEventListener("change", show);
        for (const input of [start, end, first, last]) input.addEventListener("input", () => validate());
        return {
            read() {
                let result;
                if (hours.value === "0") result = validate();
                else {
                    const count = Number(hours.value), finish = new Date();
                    result = count >= 1 && count <= 168 ? { start: new Date(finish.getTime() - count * 3600000), end: finish } : null;
                }
                if (!form.reportValidity() || !result) return null;
                return result;
            },
            key() { return hours.value === "0" ? ["custom", start.value, first.value, end.value, last.value].join(":") : hours.value; },
            setBusy(value) { busy = value; hours.disabled = value; range.disabled = value || hours.value !== "0"; }
        };
    }
    window.BifrostTimeRange = { bind, localValue, candidates, rangeError };
})();
