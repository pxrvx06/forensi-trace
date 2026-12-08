import React from 'react';

export function SourceIcon({ source, size = 14 }) {
  switch (source) {
    case 'usb':
      return (
        <svg width={size} height={size} viewBox="0 0 16 16" fill="none" aria-hidden="true">
          <path
            d="M8 2v9M8 2L6 4M8 2l2 2M5 7v2.5L8 11l3-1.5V6.5"
            stroke="currentColor"
            strokeWidth="1.4"
            strokeLinecap="round"
            strokeLinejoin="round"
          />
          <circle cx="8" cy="13.2" r="1.4" fill="currentColor" />
        </svg>
      );
    case 'fs':
      return (
        <svg width={size} height={size} viewBox="0 0 16 16" fill="none" aria-hidden="true">
          <path
            d="M2.5 4.2A1.2 1.2 0 0 1 3.7 3h2.8l1.2 1.4h4.6a1.2 1.2 0 0 1 1.2 1.2v6.2a1.2 1.2 0 0 1-1.2 1.2H3.7a1.2 1.2 0 0 1-1.2-1.2V4.2Z"
            stroke="currentColor"
            strokeWidth="1.35"
            strokeLinejoin="round"
          />
        </svg>
      );
    case 'eventlog':
      return (
        <svg width={size} height={size} viewBox="0 0 16 16" fill="none" aria-hidden="true">
          <rect
            x="2.2"
            y="2.5"
            width="11.6"
            height="11"
            rx="1.5"
            stroke="currentColor"
            strokeWidth="1.35"
          />
          <path
            d="M5 6.2l2 1.8-2 1.8M8.2 9.8h2.8"
            stroke="currentColor"
            strokeWidth="1.35"
            strokeLinecap="round"
            strokeLinejoin="round"
          />
        </svg>
      );
    default:
      return (
        <svg width={size} height={size} viewBox="0 0 16 16" fill="none" aria-hidden="true">
          <path
            d="M3 8h3l1.5-4L9.5 12 11 8h2"
            stroke="currentColor"
            strokeWidth="1.4"
            strokeLinecap="round"
            strokeLinejoin="round"
          />
        </svg>
      );
  }
}

export default SourceIcon;
