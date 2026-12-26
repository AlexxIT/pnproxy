(() => {
    'use strict';
    const nonce = new URLSearchParams(location.hash.slice(1)).get('android');
    history.replaceState(null, '', location.pathname);
    const maxBatch = 2 * 1024 * 1024;
    const maxBuffered = 32 * 1024 * 1024;
    let port, socket, token, started = false, closed = false;
    let android = false;
    let connectTimer;
    const abort = new AbortController();
    const request = (path, method, bearer, body) => fetch(path, {
        method, body, signal: abort.signal, mode: 'same-origin',
        credentials: 'omit', cache: 'no-store', redirect: 'error',
        referrerPolicy: 'no-referrer', headers: {
            Authorization: 'Bearer ' + bearer,
            'Content-Type': 'application/octet-stream'
        }
    });
    function close() {
        if (closed) return;
        closed = true;
        clearTimeout(connectTimer);
        abort.abort();
        if (socket) socket.close();
        if (token) fetch('/api/v1/session', {
            method: 'DELETE', credentials: 'omit', redirect: 'error',
            mode: 'same-origin', cache: 'no-store', referrerPolicy: 'no-referrer',
            headers: {Authorization: 'Bearer ' + token}
        }).catch(() => {});
        if (port) port.postMessage(android ? JSON.stringify({t: 'close'}) : {t: 'close'});
    }
    function frames(value, split) {
        if (!(value instanceof ArrayBuffer) || !value.byteLength || value.byteLength > maxBatch) throw Error('batch');
        const view = new DataView(value), result = split ? [] : null;
        for (let i = 0, n = 0; i < value.byteLength; n++) {
            if (value.byteLength - i < 8 || n >= 4096) throw Error('header');
            const length = view.getUint32(i + 4);
            if (length > 1048576 || i + 8 + length > value.byteLength) throw Error('length');
            if (result) result.push(value.slice(i, i + 8 + length));
            i += 8 + length;
        }
        return result;
    }
    async function start(value) {
        const hello = new DataView(value);
        if (hello.byteLength !== 9 || hello.getUint32(0) !== 0x10000000 || hello.getUint32(4) !== 1 || hello.getUint8(8) !== 1) throw Error('hello');
        const deadline = Date.now() + 90000;
        let response;
        for (;;) {
            response = await request('/api/v1/session', 'POST', bootstrap, value);
            if (response.status !== 503) break;
            const delay = Math.max(1, Number(response.headers.get('Retry-After')) || 1) * 1000;
            if (Date.now() + delay > deadline) throw Error('session timeout');
            await new Promise(resolve => setTimeout(resolve, delay));
            if (closed) return;
        }
        if (!response.ok || response.headers.get('X-Carrier-Mode') !== 'websocket') throw Error('session');
        token = response.headers.get('X-Session-Token');
        if (!/^[A-Za-z0-9_-]{43}$/.test(token || '')) throw Error('token');
        const welcome = await response.arrayBuffer();
        const header = new DataView(welcome);
        if (header.byteLength !== 8 || header.getUint32(0) !== 0x11000000 || header.getUint32(4) !== 0) throw Error('welcome');
        if (closed) return;
        const protocol = 'tproxy-v1.' + token;
        socket = new WebSocket('wss://' + location.host + '/api/v1/ws', protocol);
        socket.binaryType = 'arraybuffer';
        socket.onopen = () => {
            if (closed) return;
            if (socket.protocol !== protocol) return close();
            clearTimeout(connectTimer);
            port.postMessage(welcome);
        };
        socket.onmessage = event => {
            try { for (const frame of frames(event.data, true)) port.postMessage(frame); }
            catch (_) { close(); }
        };
        socket.onerror = socket.onclose = close;
    }
    function receive(event) {
        if (closed) return;
        try {
            let value = event.data;
            if (android && typeof value === 'string') value = JSON.parse(value);
            if (value && value.t === 'close') return close();
            frames(value);
            if (!started) {
                started = true;
                connectTimer = setTimeout(close, 90000);
                start(value).catch(close);
            } else {
                if (!socket || socket.readyState !== WebSocket.OPEN || socket.bufferedAmount + value.byteLength > maxBuffered) return close();
                socket.send(value);
            }
        } catch (_) { close(); }
    }
    if (nonce && /^[A-Za-z0-9_-]{43}$/.test(nonce) && window.TelegramWebProxy) {
        android = true;
        port = window.TelegramWebProxy;
        port.onmessage = receive;
        port.postMessage(JSON.stringify({t: 'tproxy-android-init', v: 1, nonce}));
    } else {
        window.addEventListener('message', event => {
            if (port || event.source !== parent || parent === window || !/^http:\/\/127\.0\.0\.1:[0-9]+$/.test(event.origin) || !event.data || event.data.t !== 'tproxy-init' || event.data.v !== 1 || event.ports.length !== 1) return;
            port = event.ports[0];
            port.onmessage = receive;
            port.start();
        });
    }
    window.addEventListener('pagehide', close);
})();
