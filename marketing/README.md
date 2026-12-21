# Launch images

Not deployed. Source for the before/after image and the link-preview card (`public/og.png`).

- `make-flat.js`, `make-segmented.js` build the two example designs from the engine
  (`node marketing/make-flat.js > marketing/flat.json`); both print their findings.
- `compare.html` and `og.html` lay the screenshots out. To rebuild: screenshot each design's canvas with
  `tests/browser.mjs --size 1600x1000 --scale 2 --shot`, trim to the diagram, copy the pages here next to
  `public/fonts`, `tokens.css`, `theme.js` and `favicon.svg`, serve that folder and screenshot
  `compare.html?theme=light|dark` at 1600x900 and `og.html` at 1200x630.
