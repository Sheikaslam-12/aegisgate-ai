import React from "react";
import { CheckCircle2, FileWarning, ShieldAlert, ShieldCheck } from "lucide-react";

const BADGE_STYLES = {
  ALLOW: {
    label: "ALLOW",
    classes: "bg-emerald-50 text-emerald-700 border-emerald-200",
    dot: "bg-emerald-500",
    Icon: CheckCircle2,
  },
  REDACT_AND_FORWARD: {
    label: "REDACT",
    classes: "bg-blue-50 text-blue-700 border-blue-200",
    dot: "bg-blue-600",
    Icon: ShieldCheck,
  },
  STEP_UP_APPROVAL: {
    label: "STEP-UP",
    classes: "bg-amber-50 text-amber-800 border-amber-200",
    dot: "bg-amber-500",
    Icon: FileWarning,
  },
  BLOCK: {
    label: "BLOCK",
    classes: "bg-red-50 text-red-700 border-red-200",
    dot: "bg-red-600",
    Icon: ShieldAlert,
  },
};

export function ActionBadge({ action, size = "sm", showFullName = false }) {
  const cfg = BADGE_STYLES[action] || BADGE_STYLES.BLOCK;
  const Icon = cfg.Icon;
  const text = showFullName ? action : cfg.label;
  const padding = size === "lg" ? "px-3 py-1.5 text-xs" : "px-2.5 py-0.5 text-[11px]";

  return (
    <span
      className={`inline-flex items-center gap-1.5 rounded-full border font-semibold tracking-wide ${padding} ${cfg.classes}`}
    >
      <Icon className={size === "lg" ? "h-4 w-4" : "h-3.5 w-3.5"} />
      <span>{text}</span>
    </span>
  );
}
