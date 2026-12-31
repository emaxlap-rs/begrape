package it.team34.begrape.plugin;

import it.team34.begrape.types.FindingSource;
import it.team34.begrape.types.Severity;

import java.util.List;
import java.util.Optional;

/** Una vulnerabilità del report (rf-02_06): per il registro anche componente d'origine e percorso. */
public record ReportLine(String component, String id, Severity severity, FindingSource origin,
                         Optional<String> originComponent, List<String> path, boolean withdrawn) {

    public boolean exceedsThreshold(Severity threshold) {
        return !withdrawn && severity.isAtLeast(threshold);
    }

    public String text() {
        var sb = new StringBuilder();
        sb.append(String.format("[%-10s] %s %s origine=%s", severity.text(), id, component, originText()));
        originComponent.ifPresent(o -> sb.append(" da ").append(o));
        if (path.size() > 1) {
            sb.append(" percorso: ").append(String.join(" → ", path));
        }
        if (withdrawn) {
            sb.append(" (ritirata, non conta per la soglia)");
        }
        return sb.toString();
    }

    /** Il report è in italiano: il nome della costante non va stampato. */
    private String originText() {
        return switch (origin) {
            case SCANNER -> "scanner";
            case REGISTRY -> "registro";
        };
    }
}
