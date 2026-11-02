import assert from 'node:assert/strict'
import test from 'node:test'
import React from 'react'
import { renderToStaticMarkup } from 'react-dom/server'
import { TelemetryText } from '../src/TelemetryText.mjs'

test('command-line XSS payload renders as inert text', () => {
  const commandLine = '<img src=x onerror="alert(1)"><script>alert(2)</script>'
  const markup = renderToStaticMarkup(React.createElement(TelemetryText, null, commandLine))

  assert.match(markup, /&lt;img src=x onerror=&quot;alert\(1\)&quot;&gt;/)
  assert.match(markup, /&lt;script&gt;alert\(2\)&lt;\/script&gt;/)
  assert.doesNotMatch(markup, /<img|<script/)
})
