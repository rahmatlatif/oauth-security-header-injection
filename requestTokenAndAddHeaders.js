function requestTokenAndAddHeaders(request, session, config) {
    var OVERRIDE_CSP = "default-src 'self'";

    // ---- Parse inbound x-www-form-urlencoded body safely ----
    var raw = (request && request.Body) ? String(request.Body) : "";
    var params = {};
    if (raw.length) {
        raw.split("&").forEach(function (kv) {
            var idx = kv.indexOf("=");
            if (idx > -1) {
                var k = kv.substring(0, idx);
                var v = kv.substring(idx + 1);
                v = v.replace(/\+/g, " ");
                try { v = decodeURIComponent(v); } catch (e) {}
                params[k] = v;
            }
        });
    }

    var clientId     = params["client_id"] || "";
    var clientSecret = params["client_secret"] || "";
    var grantType    = params["grant_type"] || "client_credentials";

    // ---- Reuse inbound Authorization header ----
    var inboundAuthStr = String((request && request.Headers && request.Headers["Authorization"]) || "");
    log("VE: Inbound Authorization: " + (inboundAuthStr ? inboundAuthStr.slice(0,20) + "..." : "missing"));
    log("VE: grant_type=" + grantType + " client_id=" + (clientId || "<missing>"));

    // ---- Build outbound form body ----
    var requestBody =
        "grant_type="    + encodeURIComponent(grantType)    + "&" +
        "client_id="     + encodeURIComponent(clientId)     + "&" +
        "client_secret=" + encodeURIComponent(clientSecret);

    var requestDetails = {
        "Method": "POST",
        "Body": requestBody,
        "Headers": {
            "Content-Type": "application/x-www-form-urlencoded",
            "Authorization": inboundAuthStr
        },
        "Domain": "http://localhost:8080",
        "Resource": "/oauth-api/oauth/token",
        "FormData": {}
    };

    log("VE: Outbound → " + requestDetails.Domain + requestDetails.Resource);
    log("VE: Outbound form (masked): grant_type=" + grantType + "&client_id=" + clientId + "&client_secret=***");

    // ---- Call upstream token endpoint ----
    var res = TykMakeHttpRequest(JSON.stringify(requestDetails));
    var oauthResponse = JSON.parse(res);

    var code = (typeof oauthResponse.Code !== "undefined") ? oauthResponse.Code : 500;
    var bodyStr = (typeof oauthResponse.Body !== "undefined") ? String(oauthResponse.Body) : "";
    log("VE: Upstream code=" + code);
    log("VE: Upstream body (first 160 chars): " + bodyStr.slice(0,160));

    // ---- Normalize headers: arrays -> first string; drop hop-by-hop & content-length ----
    var upstream = oauthResponse.Headers || {};
    var merged = {};
    var hopByHop = {
        "connection": true,
        "transfer-encoding": true,
        "keep-alive": true,
        "proxy-authenticate": true,
        "proxy-authorization": true,
        "te": true,
        "trailer": true,
        "upgrade": true,
        "content-length": true // let gateway set it
    };

    Object.keys(upstream).forEach(function (k) {
        if (!k) return;
        var key = String(k);
        var lc  = key.toLowerCase();
        if (hopByHop[lc]) return;

        var val = upstream[key];
        // If array, take first; else coerce to string
        if (Array.isArray(val)) {
            merged[key] = val.length ? String(val[0]) : "";
        } else {
            merged[key] = String(val);
        }
    });

    // Ensure Content-Type exists (token endpoints usually set it already)
    if (!merged["Content-Type"] && !merged["content-type"]) {
        merged["Content-Type"] = "application/json";
    }

    // ---- Override CSP "on top" ----
    merged["Content-Security-Policy"] = OVERRIDE_CSP;

    // ---- Return upstream body & normalized+overridden headers ----
    var response = {
        Body: bodyStr,
        Headers: merged, // MUST be string->string
        Code: (typeof code === "number" ? code : 500)
    };

    return TykJsResponse(response, session.meta_data);
}