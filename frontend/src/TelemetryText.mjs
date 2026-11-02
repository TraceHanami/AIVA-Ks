import React from 'react'

/** Render untrusted telemetry using React's text-node escaping. */
export function TelemetryText({ children }) {
  return React.createElement(React.Fragment, null, children)
}
