(function() {
if (typeof window === 'undefined') return;

// 1. Console Logging Buffer (initialized first so all polyfill catch blocks log cleanly)
window.__hros_logs = window.__hros_logs || [];
var _log = function(level, args) {
    var str = Array.prototype.slice.call(args).join(' ');
    window.__hros_logs.push('[' + level + '] ' + str);
};
if (!window.console) window.console = {};
window.console.log = function() { _log('LOG', arguments); };
window.console.warn = function() { _log('WARN', arguments); };
window.console.error = function() { _log('ERROR', arguments); };
window.console.info = function() { _log('INFO', arguments); };
window.console.debug = function() { _log('DEBUG', arguments); };

// 2. RFC 6265bis Origin-Scoped Cookie Jar & Origin-Isolated Storage Subsystem
var _MAX_COOKIE_BYTES = 4096;
var _MAX_COOKIES_PER_HOST = 50;
var _MAX_COOKIES_TOTAL = 512;
var _COOKIE_NAME_RE = /^[!#$%&'*+\-.^_`|~0-9A-Za-z]{1,256}$/;
var _CTL_BYTE_RE = /[\x00-\x1f\x7f]/;
var _IPV4_LITERAL_RE = /^(?:\d{1,3}\.){3}\d{1,3}$/;
var _PUBLIC_SUFFIXES = Object.create(null);
[
    'com', 'org', 'net', 'edu', 'gov', 'mil', 'int', 'io', 'co', 'ai', 'uk', 'de', 'fr',
    'jp', 'au', 'ca', 'eu', 'ch', 'nl', 'se', 'no', 'es', 'it', 'br', 'in', 'cn', 'kr',
    'app', 'dev', 'page', 'cloud', 'xyz', 'info', 'biz', 'me', 'tv', 'cc', 'gg',
    'co.uk', 'org.uk', 'ac.uk', 'gov.uk', 'com.au', 'net.au', 'org.au', 'co.jp', 'ne.jp',
    'co.nz', 'com.br', 'github.io', 'gitlab.io', 'pages.dev', 'vercel.app', 'netlify.app',
    'appspot.com', 'cloudfront.net', 'amazonaws.com', 'localhost', 'local', 'internal', 'invalid', 'test'
].forEach(function(s) { _PUBLIC_SUFFIXES[s] = true; });

var _cookieJar = [];

function _parseOriginUrl(rawUrl) {
    if (!rawUrl || typeof rawUrl !== 'string') return null;
    var s = rawUrl.trim();
    if (!s || /^(?:data|about|blob|javascript|file):/i.test(s) || s === 'null') return null;
    var m = /^(https?):\/\/([^\/?#]+)([^\?#]*)/i.exec(s);
    if (!m) return null;
    var scheme = m[1].toLowerCase();
    var authority = m[2];
    var path = m[3] || '/';
    if (path.charAt(0) !== '/') path = '/' + path;
    var host = authority;
    var port = scheme === 'https' ? '443' : '80';
    if (authority.charAt(0) === '[') {
        var rb = authority.indexOf(']');
        if (rb < 0) return null;
        host = authority.slice(0, rb + 1).toLowerCase();
        if (authority.charAt(rb + 1) === ':') port = authority.slice(rb + 2);
    } else {
        var ci = authority.indexOf(':');
        if (ci >= 0) {
            host = authority.slice(0, ci);
            port = authority.slice(ci + 1) || port;
        }
        host = host.toLowerCase().replace(/\.+$/, '');
    }
    if (!host || _CTL_BYTE_RE.test(host) || /[\/\\@\s]/.test(host)) return null;
    return {
        scheme: scheme,
        host: host,
        port: port,
        path: path,
        origin: scheme + '://' + host + ':' + port,
        isSecure: scheme === 'https'
    };
}

function _getDocUrlInfo() {
    var cand = '';
    if (window.__hros_base_url && typeof window.__hros_base_url === 'string') {
        cand = window.__hros_base_url;
    } else if (window.location && typeof window.location.href === 'string' && window.location.href) {
        cand = window.location.href;
    } else if (document.baseURI && typeof document.baseURI === 'string') {
        cand = document.baseURI;
    }
    return _parseOriginUrl(cand);
}

function _isIpLiteral(host) {
    return host.charAt(0) === '[' || _IPV4_LITERAL_RE.test(host);
}

function _isPublicSuffix(dom) {
    if (!dom || dom.indexOf('.') < 0) return true;
    return _PUBLIC_SUFFIXES[dom] === true;
}

function _domainMatches(reqHost, cookieDomain, hostOnly) {
    if (reqHost === cookieDomain) return true;
    if (hostOnly || _isIpLiteral(reqHost)) return false;
    return reqHost.length > cookieDomain.length + 1 &&
        reqHost.slice(reqHost.length - cookieDomain.length - 1) === '.' + cookieDomain;
}

function _defaultCookiePath(reqPath) {
    if (!reqPath || reqPath.charAt(0) !== '/') return '/';
    var lastSlash = reqPath.lastIndexOf('/');
    if (lastSlash <= 0) return '/';
    return reqPath.slice(0, lastSlash);
}

function _pathMatches(reqPath, cookiePath) {
    if (reqPath === cookiePath) return true;
    if (reqPath.indexOf(cookiePath) !== 0) return false;
    if (cookiePath.charAt(cookiePath.length - 1) === '/') return true;
    return reqPath.charAt(cookiePath.length) === '/';
}

function _registrableDomain(host) {
    if (_isIpLiteral(host) || host.indexOf('.') < 0) return host;
    var labels = host.split('.');
    if (labels.length <= 2) return host;
    var last2 = labels.slice(-2).join('.');
    if (_PUBLIC_SUFFIXES[last2] === true && labels.length >= 3) {
        return labels.slice(-3).join('.');
    }
    return last2;
}

function _isSameSite(docInfo, targetInfo) {
    if (!docInfo || !targetInfo) return false;
    if (docInfo.host === targetInfo.host) return true;
    if (_isIpLiteral(docInfo.host) || _isIpLiteral(targetInfo.host)) return false;
    return _registrableDomain(docInfo.host) === _registrableDomain(targetInfo.host);
}

function _pruneExpiredCookies(nowMs) {
    for (var i = _cookieJar.length - 1; i >= 0; i--) {
        if (_cookieJar[i].expiresAt !== null && _cookieJar[i].expiresAt <= nowMs) {
            _cookieJar.splice(i, 1);
        }
    }
}

function _storeCookieInternal(rawStr, urlInfo, fromHttp) {
    if (!urlInfo || typeof rawStr !== 'string' || !rawStr) return false;
    if (rawStr.length > _MAX_COOKIE_BYTES * 2 || _CTL_BYTE_RE.test(rawStr)) return false;

    var segments = rawStr.split(';');
    var nameVal = segments[0];
    var eqIdx = nameVal.indexOf('=');
    if (eqIdx <= 0) return false;
    var name = nameVal.slice(0, eqIdx).trim();
    var value = nameVal.slice(eqIdx + 1).trim();
    if (!_COOKIE_NAME_RE.test(name)) return false;
    if (name.length + value.length > _MAX_COOKIE_BYTES) return false;

    var domainAttr = null;
    var pathAttr = null;
    var explicitRootPath = false;
    var expiresAt = null;
    var maxAgeSeen = false;
    var secure = false;
    var httpOnly = false;
    var sameSite = 'lax';

    for (var i = 1; i < segments.length; i++) {
        var seg = segments[i].trim();
        if (!seg) continue;
        var aeq = seg.indexOf('=');
        var ak = (aeq >= 0 ? seg.slice(0, aeq) : seg).trim().toLowerCase();
        var av = aeq >= 0 ? seg.slice(aeq + 1).trim() : '';
        if (ak === 'secure') {
            secure = true;
        } else if (ak === 'httponly') {
            httpOnly = true;
        } else if (ak === 'domain') {
            if (!av) continue;
            var cleanDom = av.replace(/^\.+/, '').toLowerCase();
            if (!cleanDom || cleanDom.charAt(cleanDom.length - 1) === '.') return false;
            domainAttr = cleanDom;
        } else if (ak === 'path') {
            if (av && av.charAt(0) === '/') {
                pathAttr = av;
                explicitRootPath = (av === '/');
            }
        } else if (ak === 'max-age') {
            if (!/^[+-]?\d+$/.test(av)) continue;
            var sec = parseInt(av, 10);
            maxAgeSeen = true;
            expiresAt = sec <= 0 ? 0 : Date.now() + sec * 1000;
        } else if (ak === 'expires' && !maxAgeSeen) {
            var parsedDate = Date.parse(av);
            if (!isNaN(parsedDate)) expiresAt = parsedDate;
        } else if (ak === 'samesite') {
            var ssl = av.toLowerCase();
            if (ssl === 'strict' || ssl === 'lax' || ssl === 'none') sameSite = ssl;
        }
    }

    // RFC 6265bis §5.5: non-HTTP APIs (document.cookie) MUST NOT set HttpOnly cookies
    if (httpOnly && !fromHttp) return false;
    // Secure cookies require an HTTPS origin
    if (secure && !urlInfo.isSecure) return false;
    // SameSite=None requires Secure attribute
    if (sameSite === 'none' && !secure) return false;

    // RFC 6265bis §4.1.3 Cookie Prefixes (case-insensitive per draft-ietf-httpbis-rfc6265bis): __Secure- and __Host-
    var lowerName = name.toLowerCase();
    if (lowerName.indexOf('__secure-') === 0) {
        if (!secure || !urlInfo.isSecure) return false;
    }
    if (lowerName.indexOf('__host-') === 0) {
        if (!secure || !urlInfo.isSecure || domainAttr !== null || !explicitRootPath) return false;
    }

    var hostOnly = true;
    var finalDomain = urlInfo.host;
    if (domainAttr !== null) {
        if (_isIpLiteral(urlInfo.host)) {
            if (domainAttr !== urlInfo.host) return false;
        } else {
            if (_isPublicSuffix(domainAttr)) return false;
            if (!_domainMatches(urlInfo.host, domainAttr, false)) return false;
            hostOnly = false;
            finalDomain = domainAttr;
        }
    }
    var finalPath = pathAttr || _defaultCookiePath(urlInfo.path);
    var nowMs = Date.now();
    _pruneExpiredCookies(nowMs);

    var existingIdx = -1;
    for (var j = 0; j < _cookieJar.length; j++) {
        var c = _cookieJar[j];
        if (c.name === name && c.domain === finalDomain && c.path === finalPath) {
            existingIdx = j;
            break;
        }
    }
    if (existingIdx >= 0) {
        // Non-HTTP API cannot overwrite or delete an existing HttpOnly cookie
        if (_cookieJar[existingIdx].httpOnly && !fromHttp) return false;
        // Insecure origin cannot overwrite a Secure cookie (strict cookies RFC 6265bis)
        if (_cookieJar[existingIdx].secure && !urlInfo.isSecure) return false;
    }

    if (expiresAt !== null && expiresAt <= nowMs) {
        if (existingIdx >= 0) _cookieJar.splice(existingIdx, 1);
        return true;
    }

    var entry = {
        name: name,
        value: value,
        domain: finalDomain,
        hostOnly: hostOnly,
        path: finalPath,
        secure: secure,
        httpOnly: httpOnly,
        sameSite: sameSite,
        expiresAt: expiresAt,
        createdAt: existingIdx >= 0 ? _cookieJar[existingIdx].createdAt : nowMs,
        lastAccess: nowMs
    };

    if (existingIdx >= 0) {
        _cookieJar[existingIdx] = entry;
        return true;
    }

    // Enforce per-host cap (evict oldest non-HttpOnly first, else oldest for host)
    var hostCount = 0;
    var evictHostIdx = -1;
    for (var h = 0; h < _cookieJar.length; h++) {
        if (_cookieJar[h].domain === finalDomain) {
            hostCount++;
            if (evictHostIdx < 0 || (_cookieJar[evictHostIdx].httpOnly && !_cookieJar[h].httpOnly)) {
                evictHostIdx = h;
            }
        }
    }
    if (hostCount >= _MAX_COOKIES_PER_HOST && evictHostIdx >= 0) {
        _cookieJar.splice(evictHostIdx, 1);
    }
    if (_cookieJar.length >= _MAX_COOKIES_TOTAL) {
        _cookieJar.shift();
    }
    _cookieJar.push(entry);
    return true;
}

function _serializeCookiesForUrl(targetInfo, forHttp, initiatorDocInfo) {
    if (!targetInfo) return '';
    var nowMs = Date.now();
    _pruneExpiredCookies(nowMs);
    var sameSiteReq = !initiatorDocInfo || _isSameSite(initiatorDocInfo, targetInfo);
    var matched = [];
    for (var i = 0; i < _cookieJar.length; i++) {
        var c = _cookieJar[i];
        if (c.httpOnly && !forHttp) continue;
        if (c.secure && !targetInfo.isSecure) continue;
        if (!_domainMatches(targetInfo.host, c.domain, c.hostOnly)) continue;
        if (!_pathMatches(targetInfo.path, c.path)) continue;
        if (!sameSiteReq && c.sameSite !== 'none') continue;
        c.lastAccess = nowMs;
        matched.push(c);
    }
    matched.sort(function(a, b) {
        if (b.path.length !== a.path.length) return b.path.length - a.path.length;
        return a.createdAt - b.createdAt;
    });
    var parts = [];
    for (var m = 0; m < matched.length; m++) {
        parts.push(matched[m].name + '=' + matched[m].value);
    }
    return parts.join('; ');
}

function _applyHttpSetCookieHeader(rawHeader, responseUrl) {
    var info = _parseOriginUrl(responseUrl) || _getDocUrlInfo();
    if (!info || !rawHeader) return;
    if (Array.isArray(rawHeader)) {
        for (var i = 0; i < rawHeader.length; i++) {
            _storeCookieInternal(String(rawHeader[i]), info, true);
        }
    } else {
        _storeCookieInternal(String(rawHeader), info, true);
    }
}

try {
    Object.defineProperty(document, 'cookie', {
        get: function() {
            var info = _getDocUrlInfo();
            if (!info) return '';
            return _serializeCookiesForUrl(info, false, info);
        },
        set: function(v) {
            if (v === undefined || v === null) return;
            var info = _getDocUrlInfo();
            if (!info) return;
            _storeCookieInternal(String(v), info, false);
        },
        configurable: true
    });
} catch (e) {
    console.debug('[HROS-Polyfill] document.cookie defineProperty fallback:', e);
}

var _localStoresByOrigin = Object.create(null);
var _sessionStoresByOrigin = Object.create(null);
function _makeOriginStorage(backingMap) {
    function _bucket() {
        var info = _getDocUrlInfo();
        var key = info ? info.origin : 'opaque:null';
        if (!backingMap[key]) backingMap[key] = Object.create(null);
        return backingMap[key];
    }
    return {
        getItem: function(k) {
            var b = _bucket(), sk = String(k);
            return Object.prototype.hasOwnProperty.call(b, sk) ? b[sk] : null;
        },
        setItem: function(k, v) {
            var b = _bucket(), sk = String(k), sv = String(v);
            if (sk.length + sv.length > 65536) return;
            if (!Object.prototype.hasOwnProperty.call(b, sk) && Object.keys(b).length >= 256) return;
            b[sk] = sv;
        },
        removeItem: function(k) { delete _bucket()[String(k)]; },
        clear: function() {
            var info = _getDocUrlInfo();
            backingMap[info ? info.origin : 'opaque:null'] = Object.create(null);
        },
        key: function(i) {
            var ks = Object.keys(_bucket());
            return (i >= 0 && i < ks.length) ? ks[i] : null;
        },
        get length() { return Object.keys(_bucket()).length; }
    };
}
var _dum = _makeOriginStorage(_localStoresByOrigin);
var _dumSession = _makeOriginStorage(_sessionStoresByOrigin);
try {
    var t = window.localStorage;
    t.setItem('__t', '1');
    t.removeItem('__t');
} catch (e) {
    console.debug('[HROS-Polyfill] localStorage unavailable, installing in-memory store:', e);
    try {
        delete window.localStorage;
    } catch (e2) {
        console.debug('[HROS-Polyfill] delete localStorage note:', e2);
    }
    try {
        Object.defineProperty(window, 'localStorage', {
            get: function() { return _dum; },
            configurable: true
        });
    } catch (e3) {
        console.debug('[HROS-Polyfill] defineProperty localStorage note:', e3);
        try {
            window.localStorage = _dum;
        } catch (e4) {
            console.debug('[HROS-Polyfill] assign localStorage note:', e4);
        }
    }
}
try {
    var ts = window.sessionStorage;
    ts.setItem('__t', '1');
    ts.removeItem('__t');
} catch (e) {
    console.debug('[HROS-Polyfill] sessionStorage unavailable, installing in-memory store:', e);
    try {
        delete window.sessionStorage;
    } catch (e2) {
        console.debug('[HROS-Polyfill] delete sessionStorage note:', e2);
    }
    try {
        Object.defineProperty(window, 'sessionStorage', {
            get: function() { return _dumSession; },
            configurable: true
        });
    } catch (e3) {
        console.debug('[HROS-Polyfill] defineProperty sessionStorage note:', e3);
        try {
            window.sessionStorage = _dumSession;
        } catch (e4) {
            console.debug('[HROS-Polyfill] assign sessionStorage note:', e4);
        }
    }
}

// 3. High-Resolution Performance & Animation Timing
if (!window.performance) window.performance = {};
if (!window.performance.now) {
    var _start = Date.now();
    window.performance.now = function() { return Date.now() - _start; };
}
if (!window.requestAnimationFrame) {
    window.requestAnimationFrame = function(cb) {
        return setTimeout(function() { cb(window.performance.now()); }, 16);
    };
    window.cancelAnimationFrame = function(id) { clearTimeout(id); };
}

// 4. Navigator & Environment Features
try {
    Object.defineProperty(navigator, 'userAgent', {
        get: function() {
            return 'Mozilla/5.0 (HR-OS x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Servo/0.3.0 Chrome/120.0.0.0 Safari/537.36';
        },
        configurable: true
    });
    Object.defineProperty(navigator, 'onLine', {
        get: function() { return true; },
        configurable: true
    });
} catch (e) {
    console.debug('[HROS-Polyfill] navigator property override note:', e);
}

// 5. MatchMedia Polyfill
if (!window.matchMedia) {
    window.matchMedia = function(q) {
        return {
            matches: false,
            media: q,
            onchange: null,
            addListener: function() {},
            removeListener: function() {},
            addEventListener: function() {},
            removeEventListener: function() {},
            dispatchEvent: function() { return false; }
        };
    };
}

// 6. In-DOM WHATWG Fetch & W3C XMLHttpRequest Subsystem
// On real `http://` / `https://` origins, preserve Servo's native WHATWG Fetch/XHR/AbortController
// implementation (backed by `components/net/http_loader.rs::BARE_METAL_HTTP_FETCHER`), installing
// the queue-backed polyfill only on opaque `data:`/`about:` origins or when native Fetch is absent.
window.__hros_fetch_id = (window.__hros_fetch_id || 0);
window.__hros_fetch_queue = (window.__hros_fetch_queue || []);
window.__hros_pending_fetches = (window.__hros_pending_fetches || {});
window.__hros_pending_xhrs = (window.__hros_pending_xhrs || {});

var _isNativeHttpFetchOrigin = !!(
    window.location &&
    (window.location.protocol === "http:" || window.location.protocol === "https:") &&
    typeof window.fetch === "function" &&
    typeof window.XMLHttpRequest === "function"
);

function _resolveUrl(url) {
    if (!url) return "";
    var s = String(url);
    if (s.indexOf("://") !== -1 || s.indexOf("data:") === 0 || s.indexOf("blob:") === 0) {
        return s;
    }
    var base = "";
    var baseEl = document.querySelector("base");
    if (baseEl && baseEl.href) {
        base = baseEl.href;
    } else if (document.baseURI && document.baseURI.indexOf("data:") !== 0) {
        base = document.baseURI;
    } else if (window.__hros_base_url) {
        base = window.__hros_base_url;
    } else if (window.location && window.location.href && window.location.href.indexOf("data:") !== 0) {
        base = window.location.href;
    } else {
        base = "http://10.0.2.2:18080/";
    }
    if (s.charAt(0) === "/") {
        var m = base.match(/^https?:\/\/[^\/]+/i);
        var origin = m ? m[0] : "http://10.0.2.2:18080";
        return origin + s;
    }
    var lastSlash = base.lastIndexOf("/");
    var dir = lastSlash !== -1 ? base.substring(0, lastSlash + 1) : (base + "/");
    return dir + s;
}

function Headers(init) {
    this._map = {};
    if (init) {
        if (init instanceof Headers) {
            for (var k in init._map) {
                if (init._map.hasOwnProperty(k)) this._map[k] = init._map[k];
            }
        } else if (Array.isArray(init)) {
            for (var i = 0; i < init.length; i++) {
                if (init[i] && init[i].length >= 2) this.append(init[i][0], init[i][1]);
            }
        } else if (typeof init === "object") {
            for (var prop in init) {
                if (init.hasOwnProperty(prop)) this.append(prop, init[prop]);
            }
        }
    }
}
Headers.prototype.append = function(name, value) {
    var k = String(name).toLowerCase();
    var v = String(value);
    if (this._map.hasOwnProperty(k)) {
        this._map[k] += ", " + v;
    } else {
        this._map[k] = v;
    }
};
Headers.prototype.delete = function(name) {
    delete this._map[String(name).toLowerCase()];
};
Headers.prototype.get = function(name) {
    var k = String(name).toLowerCase();
    return this._map.hasOwnProperty(k) ? this._map[k] : null;
};
Headers.prototype.has = function(name) {
    return this._map.hasOwnProperty(String(name).toLowerCase());
};
Headers.prototype.set = function(name, value) {
    this._map[String(name).toLowerCase()] = String(value);
};
Headers.prototype.forEach = function(callback, thisArg) {
    for (var k in this._map) {
        if (this._map.hasOwnProperty(k)) {
            callback.call(thisArg, this._map[k], k, this);
        }
    }
};
Headers.prototype.entries = function*() {
    for (var k in this._map) {
        if (this._map.hasOwnProperty(k)) yield [k, this._map[k]];
    }
};
Headers.prototype.keys = function*() {
    for (var k in this._map) {
        if (this._map.hasOwnProperty(k)) yield k;
    }
};
Headers.prototype.values = function*() {
    for (var k in this._map) {
        if (this._map.hasOwnProperty(k)) yield this._map[k];
    }
};
if (typeof Symbol !== "undefined" && Symbol.iterator) {
    Headers.prototype[Symbol.iterator] = Headers.prototype.entries;
}
if (!_isNativeHttpFetchOrigin) {
    window.Headers = Headers;
}

function Response(body, init) {
    init = init || {};
    this._body = body != null ? String(body) : "";
    this.status = init.status != null ? Number(init.status) : 200;
    this.statusText = init.statusText != null ? String(init.statusText) : "OK";
    this.ok = this.status >= 200 && this.status < 300;
    this.headers = new Headers(init.headers);
    this.url = init.url || "";
    this.type = "basic";
    this.redirected = false;
    this.bodyUsed = false;
}
Response.prototype.text = function() {
    var self = this;
    return new Promise(function(resolve) {
        self.bodyUsed = true;
        resolve(self._body);
    });
};
Response.prototype.json = function() {
    var self = this;
    return new Promise(function(resolve, reject) {
        self.bodyUsed = true;
        try {
            resolve(JSON.parse(self._body));
        } catch (e) {
            reject(e);
        }
    });
};
Response.prototype.blob = function() {
    var self = this;
    return new Promise(function(resolve) {
        self.bodyUsed = true;
        if (typeof Blob !== "undefined") {
            resolve(new Blob([self._body], { type: self.headers.get("content-type") || "text/plain" }));
        } else {
            resolve({ size: self._body.length, type: self.headers.get("content-type") || "text/plain" });
        }
    });
};
Response.prototype.arrayBuffer = function() {
    var self = this;
    return new Promise(function(resolve) {
        self.bodyUsed = true;
        var buf = new ArrayBuffer(self._body.length);
        var view = new Uint8Array(buf);
        for (var i = 0; i < self._body.length; i++) {
            view[i] = self._body.charCodeAt(i) & 0xff;
        }
        resolve(buf);
    });
};
Response.prototype.clone = function() {
    return new Response(this._body, {
        status: this.status,
        statusText: this.statusText,
        headers: this.headers,
        url: this.url
    });
};
if (!_isNativeHttpFetchOrigin) {
    window.Response = Response;
}

function Request(input, init) {
    init = init || {};
    if (typeof input === "string") {
        this.url = input;
    } else if (input && typeof input === "object") {
        this.url = input.url || "";
        this.method = input.method || "GET";
        this.headers = new Headers(input.headers);
        this.body = input.body;
    }
    if (init.url) this.url = init.url;
    this.method = (init.method || this.method || "GET").toUpperCase();
    this.headers = new Headers(init.headers || this.headers);
    this.body = init.body !== undefined ? init.body : this.body;
    this.credentials = init.credentials || "same-origin";
    this.mode = init.mode || "cors";
}
if (!_isNativeHttpFetchOrigin) {
    window.Request = Request;
}

function XMLHttpRequest() {
    this.readyState = 0;
    this.status = 0;
    this.statusText = "";
    this.responseText = "";
    this.response = "";
    this.responseType = "";
    this.responseURL = "";
    this.timeout = 0;
    this.withCredentials = false;
    this.onload = null;
    this.onerror = null;
    this.onreadystatechange = null;
    this.ontimeout = null;
    this.onabort = null;
    this.onloadstart = null;
    this.onloadend = null;
    this.onprogress = null;
    this._reqHeaders = {};
    this._method = "GET";
    this._url = "";
    this._async = true;
    this._headersRaw = "";
    this._headers = {};
    this._events = {};
}
XMLHttpRequest.UNSENT = 0;
XMLHttpRequest.OPENED = 1;
XMLHttpRequest.HEADERS_RECEIVED = 2;
XMLHttpRequest.LOADING = 3;
XMLHttpRequest.DONE = 4;
XMLHttpRequest.prototype.UNSENT = 0;
XMLHttpRequest.prototype.OPENED = 1;
XMLHttpRequest.prototype.HEADERS_RECEIVED = 2;
XMLHttpRequest.prototype.LOADING = 3;
XMLHttpRequest.prototype.DONE = 4;

XMLHttpRequest.prototype.open = function(method, url, async) {
    this._method = String(method || "GET").toUpperCase();
    this._url = String(url || "");
    this._async = async !== false;
    this._reqHeaders = {};
    this.readyState = 1;
    this._fire("readystatechange");
    if (typeof this.onreadystatechange === "function") this.onreadystatechange();
};
XMLHttpRequest.prototype.setRequestHeader = function(header, value) {
    if (this.readyState !== 1) {
        throw new Error("DOMException: InvalidStateError");
    }
    this._reqHeaders[String(header)] = String(value);
};
XMLHttpRequest.prototype.getResponseHeader = function(header) {
    if (this.readyState < 2) return null;
    var target = String(header).toLowerCase();
    for (var k in this._headers) {
        if (k.toLowerCase() === target) return this._headers[k];
    }
    return null;
};
XMLHttpRequest.prototype.getAllResponseHeaders = function() {
    if (this.readyState < 2) return "";
    if (this._headersRaw) return this._headersRaw;
    var out = "";
    for (var k in this._headers) {
        out += k + ": " + this._headers[k] + "\r\n";
    }
    return out;
};
XMLHttpRequest.prototype.send = function(body) {
    if (this.readyState !== 1) {
        throw new Error("DOMException: InvalidStateError");
    }
    var id = ++window.__hros_fetch_id;
    var resolvedTarget = _resolveUrl(this._url);
    this._resolvedUrl = resolvedTarget;
    window.__hros_pending_xhrs[id] = this;

    var docInfo = _getDocUrlInfo();
    var targetInfo = _parseOriginUrl(resolvedTarget);
    var sameOrigin = docInfo && targetInfo && docInfo.origin === targetInfo.origin;
    if ((sameOrigin || this.withCredentials) && targetInfo) {
        var cookies = _serializeCookiesForUrl(targetInfo, true, docInfo);
        if (cookies && !this._reqHeaders["Cookie"] && !this._reqHeaders["cookie"]) {
            this._reqHeaders["Cookie"] = cookies;
        }
    }

    var bodyStr = "";
    if (body != null) {
        bodyStr = typeof body === "string" ? body : JSON.stringify(body);
    }

    window.__hros_fetch_queue.push({
        type: "xhr",
        id: id,
        url: resolvedTarget,
        method: this._method,
        headers: this._reqHeaders,
        body: bodyStr
    });
};
XMLHttpRequest.prototype.abort = function() {
    this.readyState = 0;
    this.status = 0;
    this.statusText = "";
    this.responseText = "";
    this._fire("abort");
    if (typeof this.onabort === "function") this.onabort();
};
XMLHttpRequest.prototype.addEventListener = function(type, handler) {
    if (!this._events[type]) this._events[type] = [];
    this._events[type].push(handler);
};
XMLHttpRequest.prototype.removeEventListener = function(type, handler) {
    if (!this._events[type]) return;
    this._events[type] = this._events[type].filter(function(h) { return h !== handler; });
};
XMLHttpRequest.prototype.dispatchEvent = function(event) {
    this._fire(event.type, event);
    return true;
};
XMLHttpRequest.prototype._fire = function(type, event) {
    var ev = event || { type: type, target: this, currentTarget: this };
    if (this._events[type]) {
        for (var i = 0; i < this._events[type].length; i++) {
            try {
                this._events[type][i].call(this, ev);
            } catch (e) {
                console.debug('[HROS-Polyfill] XHR event listener error:', e);
            }
        }
    }
};
if (!_isNativeHttpFetchOrigin) {
window.XMLHttpRequest = XMLHttpRequest;

window.fetch = function(input, init) {
    return new Promise(function(resolve, reject) {
        var req = new Request(input, init);
        var resolvedTarget = _resolveUrl(req.url);
        var id = ++window.__hros_fetch_id;
        window.__hros_pending_fetches[id] = { resolve: resolve, reject: reject, url: resolvedTarget };

        var headersMap = {};
        if (req.headers && req.headers._map) {
            for (var k in req.headers._map) {
                headersMap[k] = req.headers._map[k];
            }
        }
        if (req.credentials !== "omit") {
            var docInfo = _getDocUrlInfo();
            var targetInfo = _parseOriginUrl(resolvedTarget);
            var allowCreds = req.credentials === "include" || (docInfo && targetInfo && docInfo.origin === targetInfo.origin);
            if (allowCreds && targetInfo) {
                var cookies = _serializeCookiesForUrl(targetInfo, true, docInfo);
                if (cookies && !headersMap["cookie"] && !headersMap["Cookie"]) {
                    headersMap["Cookie"] = cookies;
                }
            }
        }

        var bodyStr = "";
        if (req.body != null) {
            bodyStr = typeof req.body === "string" ? req.body : JSON.stringify(req.body);
        }

        window.__hros_fetch_queue.push({
            type: "fetch",
            id: id,
            url: resolvedTarget,
            method: req.method,
            headers: headersMap,
            body: bodyStr
        });
    });
};
}

window.__hros_drain_queue = function() {
    if (!window.__hros_fetch_queue || window.__hros_fetch_queue.length === 0) return "";
    var q = window.__hros_fetch_queue;
    window.__hros_fetch_queue = [];
    return JSON.stringify(q);
};

window.__hros_resolve_fetch = function(reqId, status, statusText, headersJson, bodyText, errorMsg) {
    var p = window.__hros_pending_fetches[reqId];
    if (!p) return;
    delete window.__hros_pending_fetches[reqId];

    if (errorMsg) {
        p.reject(new TypeError(errorMsg));
        return;
    }

    var headersObj = {};
    if (typeof headersJson === "string") {
        try {
            headersObj = JSON.parse(headersJson);
        } catch (e) {
            console.debug('[HROS-Polyfill] fetch response header parse error:', e);
        }
    } else if (headersJson && typeof headersJson === "object") {
        headersObj = headersJson;
    }

    var cleanHeaders = {};
    for (var k in headersObj) {
        if (k.toLowerCase() === "set-cookie") {
            try {
                _applyHttpSetCookieHeader(headersObj[k], p.url);
            } catch (e) {
                console.debug('[HROS-Polyfill] fetch set-cookie note:', e);
            }
        } else {
            cleanHeaders[k] = headersObj[k];
        }
    }

    var resp = new Response(bodyText != null ? bodyText : "", {
        status: status || 200,
        statusText: statusText || "OK",
        headers: cleanHeaders,
        url: p.url
    });
    p.resolve(resp);
};

window.__hros_resolve_xhr = function(reqId, status, statusText, headersRaw, headersJson, bodyText, errorMsg) {
    var xhr = window.__hros_pending_xhrs[reqId];
    if (!xhr) return;
    delete window.__hros_pending_xhrs[reqId];

    if (errorMsg && (!status || status === 0)) {
        xhr.status = 0;
        xhr.statusText = errorMsg;
        xhr.readyState = 4;
        xhr._fire("readystatechange");
        if (typeof xhr.onreadystatechange === "function") xhr.onreadystatechange();
        xhr._fire("error");
        if (typeof xhr.onerror === "function") xhr.onerror({ type: "error", target: xhr });
        xhr._fire("loadend");
        if (typeof xhr.onloadend === "function") xhr.onloadend({ type: "loadend", target: xhr });
        return;
    }

    xhr.status = Number(status) || 200;
    xhr.statusText = statusText || "OK";
    xhr._headersRaw = headersRaw || "";
    if (typeof headersJson === "string") {
        try {
            xhr._headers = JSON.parse(headersJson);
        } catch (e) {
            xhr._headers = {};
            console.debug('[HROS-Polyfill] XHR response header parse error:', e);
        }
    } else {
        xhr._headers = headersJson || {};
    }
    xhr.responseText = bodyText != null ? String(bodyText) : "";
    if (xhr.responseType === "json") {
        try {
            xhr.response = JSON.parse(xhr.responseText);
        } catch (e) {
            xhr.response = null;
            console.debug('[HROS-Polyfill] XHR response JSON parse error:', e);
        }
    } else {
        xhr.response = xhr.responseText;
    }

    for (var hk in xhr._headers) {
        if (hk.toLowerCase() === "set-cookie" || hk.toLowerCase() === "set-cookie2") {
            try {
                _applyHttpSetCookieHeader(xhr._headers[hk], xhr._resolvedUrl || xhr._url);
            } catch (e) {
                console.debug('[HROS-Polyfill] XHR set-cookie note:', e);
            }
            delete xhr._headers[hk];
        }
    }

    xhr.readyState = 2;
    xhr._fire("readystatechange");
    if (typeof xhr.onreadystatechange === "function") xhr.onreadystatechange();

    xhr.readyState = 3;
    xhr._fire("readystatechange");
    if (typeof xhr.onreadystatechange === "function") xhr.onreadystatechange();

    xhr.readyState = 4;
    xhr._fire("readystatechange");
    if (typeof xhr.onreadystatechange === "function") xhr.onreadystatechange();

    if (xhr.status >= 200 && xhr.status < 400) {
        xhr._fire("load");
        if (typeof xhr.onload === "function") xhr.onload({ type: "load", target: xhr });
    } else if (xhr.status === 0) {
        xhr._fire("error");
        if (typeof xhr.onerror === "function") xhr.onerror({ type: "error", target: xhr });
    } else {
        xhr._fire("load");
        if (typeof xhr.onload === "function") xhr.onload({ type: "load", target: xhr });
    }

    xhr._fire("loadend");
    if (typeof xhr.onloadend === "function") xhr.onloadend({ type: "loadend", target: xhr });
};

if (!_isNativeHttpFetchOrigin) {
    try { globalThis.fetch = window.fetch; } catch (e) { console.debug('[HROS-Polyfill] globalThis.fetch note:', e); }
    try { globalThis.Headers = Headers; } catch (e) { console.debug('[HROS-Polyfill] globalThis.Headers note:', e); }
    try { globalThis.Request = Request; } catch (e) { console.debug('[HROS-Polyfill] globalThis.Request note:', e); }
    try { globalThis.Response = Response; } catch (e) { console.debug('[HROS-Polyfill] globalThis.Response note:', e); }
    try { globalThis.XMLHttpRequest = XMLHttpRequest; } catch (e) { console.debug('[HROS-Polyfill] globalThis.XMLHttpRequest note:', e); }
}
})();
