
(function () {
    'use strict';

    const script = document.currentScript;

    if (!script) return;

    const trackingKey = script.getAttribute('data-key');

    if (!trackingKey) {
        console.error('AdPurity: Missing tracking key.');
        return;
    }

    const scriptUrl = new URL(script.src);

    const defaultEndpoint = new URL(
        '../api/track.php',
        scriptUrl
    ).href;

    const endpoint = script.getAttribute('data-endpoint')
        || defaultEndpoint;

    if (window.__adpurityInitialized) return;

    window.__adpurityInitialized = true;

    const startTime = Date.now();

    let pageViewSent = false;
    let engagementSent = false;

    // Create a temporary visitor ID for this browser tab.
    function getVisitorId() {

        const storageKey = 'adpurity_visitor_id';

        try {

            let visitorId = sessionStorage.getItem(storageKey);

            if (!visitorId) {
                visitorId = crypto.randomUUID();
                sessionStorage.setItem(storageKey, visitorId);
            }

            return visitorId;

        } catch (error) {

            return crypto.randomUUID();

        }

    }

    const visitorId = getVisitorId();

    function getClickIdentifiers() {

        const params = new URLSearchParams(
            window.location.search
        );

        return {
            gclid: params.get('gclid') || null,
            gbraid: params.get('gbraid') || null,
            wbraid: params.get('wbraid') || null,
            fbclid: params.get('fbclid') || null,
            msclkid: params.get('msclkid') || null
        };

    }

    function sendEvent(eventName, additionalData = {}) {

        const payload = {

            tracking_key: trackingKey,

            visitor_id: visitorId,

            event: eventName,

            page_url: window.location.href,

            referrer: document.referrer || null,

            click_ids: getClickIdentifiers(),

            screen: {
                width: window.screen.width,
                height: window.screen.height
            },

            language: navigator.language || null,

            timezone: Intl.DateTimeFormat()
                .resolvedOptions().timeZone || null,

            timestamp: new Date().toISOString(),

            ...additionalData

        };

        const data = JSON.stringify(payload);

        if (
            eventName === 'engagement' &&
            navigator.sendBeacon
        ) {

            const blob = new Blob(
                [data],
                { type: 'text/plain' }
            );

            navigator.sendBeacon(endpoint, blob);

            return;

        }

        fetch(endpoint, {

            method: 'POST',

            headers: {
                'Content-Type': 'text/plain'
            },

            body: data,

            keepalive: true

        }).catch(function () {});

    }

    function trackPageView() {

        if (pageViewSent) return;

        pageViewSent = true;

        sendEvent('pageview');

    }

    function trackEngagement() {

        if (engagementSent) return;

        engagementSent = true;

        const duration = Math.round(
            (Date.now() - startTime) / 1000
        );

        sendEvent('engagement', {

            duration_seconds: duration,

            visibility: document.visibilityState

        });

    }

    if (document.readyState === 'loading') {

        document.addEventListener(
            'DOMContentLoaded',
            trackPageView,
            { once: true }
        );

    } else {

        trackPageView();

    }

    window.addEventListener(
        'pagehide',
        trackEngagement,
        { once: true }
    );

})();
