import type { DeviceCategory } from "../types/usb";

interface Props {
  category: DeviceCategory;
  size?: number;
}

export function CategoryIcon({ category, size = 18 }: Props) {
  const props = {
    width: size,
    height: size,
    viewBox: "0 0 24 24",
    fill: "none",
    stroke: "currentColor",
    strokeWidth: 1.8,
    strokeLinecap: "round" as const,
    strokeLinejoin: "round" as const,
    "aria-hidden": true,
  };

  switch (category) {
    case "keyboard":
      return (
        <svg {...props}>
          <rect x="2" y="6" width="20" height="12" rx="2" />
          <path d="M6 10h.01M10 10h.01M14 10h.01M18 10h.01M7 14h10" />
        </svg>
      );
    case "mouse":
      return (
        <svg {...props}>
          <rect x="6" y="3" width="12" height="18" rx="6" />
          <path d="M12 7v4" />
        </svg>
      );
    case "mass_storage":
      return (
        <svg {...props}>
          <path d="M10 3h4v4h-4z" />
          <rect x="7" y="7" width="10" height="14" rx="2" />
          <path d="M10 12h4" />
        </svg>
      );
    case "android_device":
      return (
        <svg {...props}>
          <rect x="6" y="2" width="12" height="20" rx="2" />
          <path d="M11 18h2" />
        </svg>
      );
    case "hub":
      return (
        <svg {...props}>
          <circle cx="12" cy="5" r="2" />
          <circle cx="5" cy="19" r="2" />
          <circle cx="12" cy="19" r="2" />
          <circle cx="19" cy="19" r="2" />
          <path d="M12 7v10M12 12H5v5M12 12h7v5" />
        </svg>
      );
    case "camera":
      return (
        <svg {...props}>
          <rect x="3" y="6" width="13" height="12" rx="2" />
          <path d="m16 10 5-3v10l-5-3z" />
        </svg>
      );
    case "audio":
      return (
        <svg {...props}>
          <path d="M4 14v-2a8 8 0 0 1 16 0v2" />
          <rect x="3" y="13" width="4" height="7" rx="1" />
          <rect x="17" y="13" width="4" height="7" rx="1" />
        </svg>
      );
    case "network":
      return (
        <svg {...props}>
          <circle cx="12" cy="12" r="9" />
          <path d="M3 12h18M12 3a13 13 0 0 1 0 18M12 3a13 13 0 0 0 0 18" />
        </svg>
      );
    case "bluetooth":
      return (
        <svg {...props}>
          <path d="m7 7 10 10-5 5V2l5 5L7 17" />
        </svg>
      );
    case "composite":
      return (
        <svg {...props}>
          <path d="M12 2 2 7l10 5 10-5-10-5z" />
          <path d="m2 17 10 5 10-5M2 12l10 5 10-5" />
        </svg>
      );
    case "hid_other":
    case "unknown":
    default:
      return (
        <svg {...props}>
          <circle cx="12" cy="12" r="9" />
          <path d="M9.5 9a2.5 2.5 0 0 1 5 0c0 2-2.5 2-2.5 4M12 17h.01" />
        </svg>
      );
  }
}
