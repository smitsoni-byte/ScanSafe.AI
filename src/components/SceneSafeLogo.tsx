interface SceneSafeLogoProps {
  variant?: 'light' | 'dark';
  size?: 'md' | 'sm';
}

export function SceneSafeLogo({
  variant = 'light',
  size = 'md',
}: SceneSafeLogoProps) {
  const isDark = variant === 'dark';
  const isSmall = size === 'sm';
  const iconSize = isSmall ? 24 : 30;

  return (
    <span
      data-testid={isDark ? 'scenesafe-logo-footer' : 'scenesafe-logo-header'}
      className="inline-flex items-center gap-2.5 shrink-0 select-none"
    >
      {/* Bespoke SceneSafe Emblem: Architectural Viewfinder + Two-Gate Verified Shield */}
      <svg
        width={iconSize}
        height={iconSize}
        viewBox="0 0 32 32"
        fill="none"
        xmlns="http://www.w3.org/2000/svg"
        aria-hidden="true"
        className="shrink-0"
      >
        {/* Rounded architectural frame */}
        <rect
          x="1"
          y="1"
          width="30"
          height="30"
          rx="6"
          fill={isDark ? '#252320' : '#141413'}
          stroke={isDark ? '#3a3732' : '#141413'}
          strokeWidth="1.25"
        />

        {/* Subtle viewfinder corner brackets ("Scene") */}
        <path
          d="M7.5 10.5V8.5C7.5 7.95 7.95 7.5 8.5 7.5H10.5M21.5 7.5H23.5C24.05 7.5 24.5 7.95 24.5 8.5V10.5M24.5 21.5V23.5C24.5 24.05 24.05 24.5 23.5 24.5H21.5M10.5 24.5H8.5C7.95 24.5 7.5 24.05 7.5 23.5V21.5"
          stroke={isDark ? '#78746c' : '#57544e'}
          strokeWidth="1.4"
          strokeLinecap="round"
        />

        {/* Protective Two-Gate Shield Silhouette ("Safe") */}
        <path
          d="M16 7.8L22.2 10.3V15.4C22.2 19.35 19.55 22.75 16 24.2C12.45 22.75 9.8 19.35 9.8 15.4V10.3L16 7.8Z"
          fill="#cc785c"
          fillOpacity="0.18"
          stroke="#cc785c"
          strokeWidth="1.65"
          strokeLinejoin="round"
        />

        {/* Verified Dual-Gate Checkmark Seal */}
        <path
          d="M13.1 16.1L15.1 18.1L19.2 13.7"
          stroke="#faf9f5"
          strokeWidth="2"
          strokeLinecap="round"
          strokeLinejoin="round"
        />
      </svg>

      {/* Crisp Two-Tone Typographic Wordmark */}
      <span
        className={`inline-flex items-baseline leading-none whitespace-nowrap tracking-[-0.03em] ${
          isSmall ? 'text-[16px]' : 'text-[20px]'
        }`}
      >
        <span
          className={`font-semibold ${
            isDark ? 'text-[#faf9f5]' : 'text-[#141413]'
          }`}
        >
          Scene
        </span>
        <span className="font-semibold text-[#cc785c]">Safe</span>
      </span>
    </span>
  );
}
