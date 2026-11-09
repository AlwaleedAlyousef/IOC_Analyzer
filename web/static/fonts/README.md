# Bundled interface fonts

These font files are served from this application's own /static/fonts path.
Google Fonts was used only as a build-time distribution source. No browser
request to Google Fonts or another font CDN is required.

- Space Grotesk 700: spacegrotesk-OFL.txt
- IBM Plex Sans 400/500: ibmplexsans-OFL.txt
- IBM Plex Mono 400/500: ibmplexmono-OFL.txt

The accompanying licenses apply to the font files. Their license/copyright
metadata is retained. Font source families are distributed through:
https://github.com/google/fonts/tree/main/ofl/spacegrotesk
https://github.com/google/fonts/tree/main/ofl/ibmplexsans
https://github.com/google/fonts/tree/main/ofl/ibmplexmono

Do not replace the local font-face URLs with external CDN URLs in the default
local analysis deployment. Future Arabic font assets require their own local
bundling and typography review.

Arabic UI uses local IBM Plex Sans Arabic 400/500/600 under the bundled
ibmplexsansarabic-OFL.txt. UI assets now use WOFF2; original TTF files may
remain for compatibility. No Google Fonts network request is required.
