using System.Text.Json;

namespace Bifrost.Services;

[Flags]
public enum EmailDeliveryOutcome { Unknown = 0, Blocked = 1, Delivered = 2, Quarantined = 4, Released = 8 }
public sealed record EmailDeliveryBadge(string Label, string Description);

public static class EmailDelivery
{
    public static EmailDeliveryOutcome Read(IEnumerable<JsonElement> roots, bool google)
    {
        var result = EmailDeliveryOutcome.Unknown;
        foreach (var root in roots)
        {
            var operation = EventNormalizer.First(root, ["Operation", "ActionType", "action"]);
            if (operation is not null && new[] { "MailItemsAccessed", "TIUrlClickData", "ClickAllowed", "ClickBlocked" }.Contains(operation, StringComparer.OrdinalIgnoreCase)) continue;
            var outcome = EmailDeliveryOutcome.Unknown;
            foreach (var path in new[] { "DeliveryAction", "deliveryAction", "DeliveryMessageInfo.DeliveryAction" })
                outcome |= EventNormalizer.First(root, [path])?.Trim().ToLowerInvariant() switch {
                    "blocked" or "rejected" => EmailDeliveryOutcome.Blocked,
                    "delivered" or "junked" or "deliveredtojunk" => EmailDeliveryOutcome.Delivered,
                    "quarantined" or "quarantine" => EmailDeliveryOutcome.Quarantined,
                    _ => EmailDeliveryOutcome.Unknown
                };
            var original = EventNormalizer.First(root, ["OriginalDeliveryLocation", "DeliveryLocation", "deliveryLocation"]);
            if (DeliveredLocation(original)) outcome |= EmailDeliveryOutcome.Delivered;
            else if (string.Equals(original, "Quarantine", StringComparison.OrdinalIgnoreCase) && !outcome.HasFlag(EmailDeliveryOutcome.Delivered))
                outcome |= EmailDeliveryOutcome.Quarantined;
            // A later quarantine or deletion is not evidence that the original delivery was blocked.
            if (DeliveredLocation(EventNormalizer.First(root, ["LatestDeliveryLocation"]))) outcome |= EmailDeliveryOutcome.Delivered;
            if (google)
            {
                foreach (var type in PhishingEvidence.NamedValues(root, "mail_event_type"))
                    outcome |= type switch {
                        "4" => EmailDeliveryOutcome.Delivered, // Spam classification after delivery.
                        "5" => EmailDeliveryOutcome.Quarantined,
                        "6" => EmailDeliveryOutcome.Released,
                        _ => EmailDeliveryOutcome.Unknown
                    };
            }
            result |= outcome;
        }
        return result;
    }

    private static bool DeliveredLocation(string? value) => value?.Trim().ToLowerInvariant() is
        "inbox" or "inbox/folder" or "inbox_folder" or "junk" or "junkfolder" or "junk folder" or "deleted items" or "deletedfolder";

    public static EmailDeliveryBadge? Badge(EmailDeliveryOutcome outcome)
    {
        var blocked = outcome.HasFlag(EmailDeliveryOutcome.Blocked);
        if (!blocked && !outcome.HasFlag(EmailDeliveryOutcome.Quarantined)) return null;
        if (outcome.HasFlag(EmailDeliveryOutcome.Delivered))
            return new(blocked ? "Mixed delivery: includes blocked" : "Quarantine and delivery reported",
                "Loaded evidence includes delivery as well as blocking or quarantine. Outcomes can differ by recipient or time; inspect the message's records.");
        if (outcome.HasFlag(EmailDeliveryOutcome.Released))
            return new(blocked ? "Blocked / release reported" : "Quarantine / release reported",
                "Loaded evidence also reports release from quarantine. Release alone does not confirm delivery.");
        return blocked
            ? new("Blocked at delivery", "The provider reports blocked delivery in the loaded evidence. This applies to the recorded recipients and time.")
            : new("Quarantined", "The provider reports quarantine in the loaded evidence; this alone does not establish the original delivery outcome.");
    }
}
