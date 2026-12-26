(function () {
  "use strict";

  // 100% client-side offline SMS scam checker mirroring Spamurai v1.1's Shared/TextFilter.swift.
  // Makes zero network requests and stores nothing.

  var MAX_SCAN_CHARS = 4096;

  // Unicode confusable map (Cyrillic, Greek & Latin-extended -> ASCII)
  var CONFUSABLES = {
    // Cyrillic lowercase
    "\u0430": "a", "\u0432": "b", "\u0441": "c", "\u0501": "d", "\u0435": "e",
    "\u0451": "e", "\u04bb": "h", "\u043d": "h", "\u0456": "i", "\u0457": "i",
    "\u0458": "j", "\u043a": "k", "\u04cf": "l", "\u043c": "m", "\u043e": "o",
    "\u0440": "p", "\u0455": "s", "\u0442": "t", "\u0443": "y", "\u0475": "v",
    "\u051d": "w", "\u0445": "x",
    // Cyrillic uppercase
    "\u0410": "A", "\u0412": "B", "\u0421": "C", "\u0415": "E", "\u0401": "E",
    "\u041d": "H", "\u04ba": "H", "\u0406": "I", "\u0407": "I", "\u04c0": "I",
    "\u0408": "J", "\u041a": "K", "\u041c": "M", "\u041e": "O", "\u0420": "P",
    "\u0405": "S", "\u0422": "T", "\u0423": "Y", "\u0425": "X",
    // Greek lowercase
    "\u03b1": "a", "\u03b2": "b", "\u03f2": "c", "\u03b5": "e", "\u03b9": "i",
    "\u03ba": "k", "\u03bc": "m", "\u03bd": "v", "\u03bf": "o", "\u03c1": "p",
    "\u03c4": "t", "\u03c5": "u", "\u03c7": "x",
    // Greek uppercase
    "\u0391": "A", "\u0392": "B", "\u03f9": "C", "\u0395": "E", "\u0396": "Z",
    "\u0397": "H", "\u0399": "I", "\u039a": "K", "\u039c": "M", "\u039d": "N",
    "\u039f": "O", "\u03a1": "P", "\u03a4": "T", "\u03a5": "Y", "\u03a7": "X",
    // Latin-extended & dot lookalikes
    "\u0131": "i", "\u0237": "j", "\u0261": "g", "\u017f": "s", "\u2113": "l",
    "\u2024": ".", "\ufe52": ".", "\uff0e": ".", "\u3000": " "
  };

  // Pure ASCII official hosts — homoglyph or punycode domains never match officialHosts.
  var OFFICIAL_HOSTS = [
    // AU postal, couriers & tolls
    "auspost.com.au", "auspo.st", "startrack.com.au", "aramex.com.au", "couriersplease.com.au",
    "sendle.com", "tollgroup.com", "teamglobalexp.com", "dhl.com",
    "linkt.com.au", "transurban.com", "eastlink.com.au", "roam.com.au", "roamexpress.com.au",
    // AU government & healthcare
    "my.gov.au", "ato.gov.au", "servicesaustralia.gov.au", "medicare.gov.au",
    "service.nsw.gov.au", "nsw.gov.au", "vicroads.vic.gov.au", "vic.gov.au",
    "qld.gov.au", "wa.gov.au", "sa.gov.au", "healthdirect.gov.au", "gov.au",
    "hotdoc.com.au", "healthengine.com.au",
    // AU banks & payments
    "commbank.com.au", "cba.com.au", "nab.com.au", "anz.com.au", "westpac.com.au",
    "macquarie.com.au", "macquarie.com", "ing.com.au", "bendigobank.com.au",
    "suncorp.com.au", "bankwest.com.au", "up.com.au", "stgeorge.com.au", "banksa.com.au",
    "bankofmelbourne.com.au", "boq.com.au", "ubank.com.au", "hsbc.com.au", "citi.com.au",
    "mebank.com.au", "payid.com.au",
    // US couriers, gov, tolls & banks
    "usps.com", "ups.com", "fedex.com", "irs.gov", "ssa.gov",
    "ezpassny.com", "e-zpassny.com", "sunpass.com", "bayareafastrak.org", "thetollroads.com",
    "chase.com", "bankofamerica.com", "wellsfargo.com", "citi.com", "citibank.com", "capitalone.com",
    // UK couriers, gov, tolls & banks
    "royalmail.com", "royalmail.co.uk", "evri.com", "dpd.co.uk", "gov.uk", "nhs.uk", "tfl.gov.uk",
    "barclays.co.uk", "hsbc.co.uk", "lloydsbank.com", "natwest.com", "monzo.com",
    "starlingbank.com", "halifax.co.uk", "santander.co.uk", "nationwide.co.uk",
    // Canada couriers, gov, tolls & banks
    "canadapost-postescanada.ca", "canadapost.ca", "canada.ca", "407etr.com", "interac.ca",
    "rbcroyalbank.com", "td.com", "scotiabank.com", "bmo.com", "cibc.com",
    // New Zealand couriers, gov & banks
    "nzpost.co.nz", "ird.govt.nz", "nzta.govt.nz", "govt.nz",
    "anz.co.nz", "asb.co.nz", "bnz.co.nz", "kiwibank.co.nz", "westpac.co.nz",
    // Major crypto platforms & common services
    "coinspot.com.au", "swyftx.com", "btcmarkets.net", "independentreserve.com",
    "coinbase.com", "binance.com", "kraken.com", "metamask.io", "ledger.com", "trustwallet.com",
    "telstra.com.au", "optus.com.au", "vodafone.com.au",
    "apple.com", "amazon.com.au", "amazon.com", "paypal.com", "uber.com", "netflix.com"
  ];

  var OFFICIAL_LOOKALIKE_BASES = OFFICIAL_HOSTS.filter(function (h) {
    return h.length >= 8 && h !== "gov.au" && h !== "gov.uk" && h !== "govt.nz";
  });

  var SHORTENER_HOSTS = new Set([
    "bit.ly", "tinyurl.com", "t.co", "rb.gy", "cutt.ly", "is.gd",
    "rebrand.ly", "shorturl.at", "s.id", "tiny.cc", "ow.ly", "qrco.de",
    "t.ly", "v.gd", "soo.gd", "clck.ru", "short.gy", "bl.ink",
    "han.gl", "u.to", "kutt.it", "gg.gg", "bit.do", "tr.im", "x.co",
    "urlz.fr", "l.ead.me"
  ]);

  var HIGH_RISK_TLDS = new Set([
    "top", "xyz", "icu", "buzz", "click", "loan", "sbs", "cfd", "vip",
    "cc", "gq", "tk", "ml", "ga", "cf", "cyou", "pw", "bid", "win",
    "xin", "rest", "bond", "lat"
  ]);

  var DISTINCTIVE_BRANDS = [
    "commbank", "netbank", "westpac", "bendigobank", "bankwest", "stgeorge", "banksa",
    "mygov", "auspost", "startrack", "linkt", "eastlink", "medicare", "centrelink",
    "servicesaustralia", "servicensw", "vicroads", "payid",
    "royalmail", "ezpass", "sunpass", "fastrak", "canadapost", "nzpost", "wakakotahi", "interac",
    "wellsfargo", "bankofamerica", "barclays", "lloydsbank", "natwest",
    "binance", "coinbase", "coinspot", "swyftx", "metamask", "trustwallet",
    "couriersplease", "aramex", "hmrc", "dvla", "usps", "fedex"
  ];

  var SHORT_BRANDS = new Set([
    "nab", "anz", "ato", "cba", "ing", "irs", "cra", "ird", "nhs",
    "ups", "dhl", "evri", "dpd", "chase", "citi", "hsbc", "monzo",
    "bnz", "asb", "kiwibank", "macquarie", "suncorp", "kraken", "ledger", "ubank"
  ]);

  var PHISHING_DOMAIN_TOKENS = new Set([
    "verify", "verification", "secure", "security", "login", "signin", "sign",
    "pay", "payment", "refund", "rebate", "rebates", "claim", "redelivery",
    "delivery", "parcel", "track", "tracking", "help", "support", "alert",
    "update", "confirm", "billing", "auth", "account", "portal", "banking",
    "online", "toll", "tolls", "fine", "fines", "kyc", "wallet", "sync",
    "unlock", "restore", "cancel", "stop", "check", "id", "au", "uk", "us",
    "ca", "nz", "gov", "tax", "notice", "fix"
  ]);

  var HIGH_SIGNAL_PHISHING_DOMAIN_TOKENS = new Set([
    "verify", "verification", "secure", "security", "login", "signin",
    "pay", "payment", "refund", "rebate", "claim", "redelivery", "alert",
    "update", "confirm", "billing", "auth", "unlock", "restore", "cancel",
    "kyc", "sync", "toll", "fine", "tax"
  ]);

  // Core gov / tax / toll / fine / account phishing phrases (bare toll, medicare, nhs, payid are cue-gated)
  var SCAM_PHRASES = [
    /\blinkt\b/i,
    /\b(unpaid|overdue|outstanding|pending|missed)\s+(?:[\w-]+\s+){0,2}tolls?\b/i,
    /\btolls?\s+(?:notice|invoice|bill|balance|fee|fees|charge|charges|debt|fine|payment|account|overdue|unpaid|outstanding|due|reminder|trip|road fee)\b/i,
    /\b(?:pay|settle|clear)\s+(?:your\s+)?(?:[\w-]+\s+){0,2}tolls?\b/i,
    /\be-?toll\b/i,
    /\beastlink\b/i,
    /\broam\s?(express|tolls?|tag|account|notice)\b/i,
    /\btransport for nsw\b/i,
    /\btransport and main roads\b/i,
    /\btmr\s+(qld|queensland|fine|toll|rego|registration|licen[cs]e|notice|infringement)\b/i,
    /\be-?z ?pass\b/i, /\bsunpass\b/i, /\bfastrak\b/i,
    /\bdart ?charge\b/i, /\bulez\b/i, /\b407 ?etr\b/i, /\bnzta\b/i, /\bwaka kotahi\b/i,
    /\bservice nsw\b/i, /\brevenue nsw\b/i, /\bvicroads\b/i, /\bfines victoria\b/i,
    /\bsper\s+(qld|queensland|fine|debt|notice|enforcement|penalty)\b/i,
    /\b(overdue|unpaid|outstanding)\s+(fine|infringement|penalty|toll)\b/i,
    /\bpenalty notice\b/i, /\bdemerit points?\b/i,
    /\b(road|traffic|speeding)\s+(fine|infringement|offen[cs]e)\b/i,
    /\blicen[cs]e\s+(has been |is |will be )?(suspended|cancelled|canceled|revoked)\b/i,
    /\bvehicle registration\s+(suspended|expired|overdue)\b/i,
    /\bmygov\b/i, /\bato\b/i, /tax (refund|rebate)/i, /\bcentrelink\b/i,
    /services australia/i,
    /cost of living (payment|relief|rebate|bonus|support)/i,
    /\b(energy|electricity|power|fuel)\s+(rebate|relief|bill relief|subsidy)\b/i,
    /\birs\b/i, /\busps\b/i, /\bhmrc\b/i, /\bdvla\b/i,
    /\bcra\b/i, /canada revenue/i, /\binterac\b/i,
    /inland revenue/i, /\bird\b/i,
    /account (has been |is |was |will be )?(suspended|locked|restricted|frozen|compromised|deactivated|disabled)/i,
    /(verify|confirm|update|reactivate|re-activate|restore|validate|unlock) your (account|identity|password|credentials|bank details|card details|billing|security)/i
  ];

  // Cue-gated health & payment brands
  var MEDICARE_BRAND_RE = /\bmedicare\b/i;
  var MEDICARE_CUE_RE = /\b(rebate|refund|claim|expired|expiring|suspended|restricted|locked|benefit|entitlement|billing|(?:update|verify|confirm|renew|replace)\s+(?:your\s+)?(?:medicare|card|bank|details|info|account|identity)|new\s+medicare\s+card|payment\s+(?:pending|due|required|failed))\b/i;
  var NHS_BRAND_RE = /\bnhs\b/i;
  var NHS_CUE_RE = /\b(pay\b|payment|fee|card details|bank details|refund|rebate|claim|expired|suspended|locked|covid pass|winter fuel|cost of living|order\s+(?:your\s+)?(?:free\s+)?(?:test|kit|pass)|(?:verify|update|confirm)\s+(?:your\s+)?(?:identity|account|details|card|bank|nhs))\b/i;
  var PAYID_BRAND_RE = /\bpay ?id\b/i;
  var PAYID_CUE_RE = /\b(pending|on hold|held|claim|receive|upgrade\s+(?:your\s+)?(?:account|pay ?id)|business account|account limit|suspended|locked|frozen|cancel|dispute|refund|unauthori[sz]ed|expired|(?:confirm|verify|update)\s+(?:your\s+)?(?:payment|transfer|pay ?id|account|bank|details|now|immediately))\b/i;

  // Bank impersonation (unambiguous vs ambiguous words like "chase", "macquarie", "bendigo", "st george", "suncorp")
  var BANK_BRAND_RE = /\b(commbank|commonwealth bank|netbank|cba|nab|national australia bank|anz|westpac|ing(?: bank| direct)?|bankwest|up bank|banksa|bank of melbourne|boq|bank of queensland|ubank|bank of america|bofa|wells fargo|citi(?:bank)?|barclays|hsbc|lloyds(?: bank)?|natwest|monzo|rbc|royal bank|td\s+(?:bank|canada|trust|easyweb|alert)|bnz|kiwibank|asb|(?:chase|macquarie|bendigo|st\.?\s?george|suncorp)\s+(?:bank|banking|account|card|online|fraud|alert|security|authenticator|pay|checking|savings))\b/i;
  var AMBIGUOUS_BANK_BRAND_RE = /\b(chase|macquarie|bendigo|st\.?\s?george|suncorp)\b/i;
  var BANK_STRONG_FRAUD_CUE_RE = /\b(suspended|locked|frozen|restricted|disabled|compromised|deactivated|unusual (?:activity|login|sign[- ]?in|transaction)|suspicious (?:activity|login|sign[- ]?in|transaction|charge|attempt)|unauthori[sz]ed (?:transaction|payment|transfer|login|access|activity|charge)|cancel (?:this |the )?(?:payment|transaction|transfer)|stop (?:this |the )?payment|dispute (?:this |the )?(?:charge|transaction)|wasn'?t you|did not authori[sz]e|didn'?t make|new payee|payee added|new recipient|beneficiary added|scheduled payment|security alert|fraud alert|card (?:blocked|suspended|locked|frozen)|online banking|internet banking|digital wallet|apple pay|google pay|netcode|osko|pay ?id)\b/i;
  var BANK_PHISHING_CUE_RE = /\b(suspended|locked|frozen|restricted|disabled|compromised|deactivated|unusual (?:activity|login|sign[- ]?in|transaction)|suspicious (?:activity|login|sign[- ]?in|transaction|charge|attempt)|unauthori[sz]ed (?:transaction|payment|transfer|login|access|activity|charge)|cancel (?:this |the )?(?:payment|transaction|transfer)|stop (?:this |the )?payment|dispute (?:this |the )?(?:charge|transaction)|wasn'?t you|did not authori[sz]e|didn'?t make|new payee|payee added|new recipient|beneficiary added|scheduled payment|security alert|fraud alert|card (?:blocked|suspended|locked|frozen)|(?:verify|confirm|update|reactivate|re-activate|restore|unlock|secure)\s+(?:your\s+)?(?:account|card|details|identity|device|mobile|security|banking|login|netbank|netcode|payment|transfer|pay ?id|now|immediately|here)|pay ?id|osko|netcode|apple pay|google pay|digital wallet)\b/i;

  // Delivery / parcel
  var DELIVERY_RE = /\b(parcel|package|delivery|redelivery|shipment|postage|customs|auspost|australia post|startrack|dhl|usps|ups|fedex|royal mail|evri|dpd|aramex|couriers ?please|sendle|canada post|nz post|courier)\b/i;
  var PAYMENT_SIGNIN_RE = /\b(pay\b|payment (?:is )?(?:due|required)|(?:unpaid|outstanding|redelivery|delivery|shipping|postage|customs) (?:\w+ )?(?:fee|duty|postage|balance|charge)|(?:sign|log)[ -]?in\b|(?:enter|provide|confirm|verify|update) (?:your )?(?:card|bank|payment|account|login|password|credentials)\b)/i;
  var DELIVERY_ADDRESS_CUE_RE = /\b((?:incomplete|invalid|missing|incorrect|unverified) (?:shipping |delivery |postal )?address|(?:update|confirm|verify) (?:your )?(?:shipping |delivery |postal )?address)\b/i;

  // Family impersonation ("Hi Mum / Hi Dad")
  var PARENT_GREETING_RE = /\b(hi|hey|hello|dear)[,\s]+(mum|mom|dad|mam|mummy|daddy)\b/i;
  var NEW_NUMBER_CUE_RE = /\b((new|temp(?:orary)?|different|spare)\s+(?:phone\s+)?(number|mobile|sim|phone(?!\s+(?:case|charger|cover|screen|plan|bill)))|(friend'?s|mate'?s|work)\s+(phone|number|mobile)|(texting|messaging|contacting)\s+(?:you\s+)?from\s+(?:a|this)\s+(?:new|temp(?:orary)?|different|friend'?s))\b/i;
  var BROKEN_PHONE_CUE_RE = /\b(phone\s+(?:broke|broken|died|fell|dropped|lost|stolen|damaged|stopped)|(?:broke|broken|dropped|lost|smashed|damaged)\s+my\s+phone|phone\s+in\s+(?:the\s+)?(?:water|toilet|pool))\b/i;
  var FAMILY_REDIRECT_OR_MONEY_RE = /\b(whatsapp|what's app|save\s+this\s+number|message\s+me\s+on|text\s+me\s+on|pay\s+a\s+bill|transfer\s+(?:some\s+)?money|bank\s+transfer|pay ?id|urgent\s+payment|can\s+you\s+transfer)\b/i;

  // Crypto impersonation & seed-phrase theft
  var CRYPTO_BRAND_RE = /\b(binance|coinbase|coinspot|swyftx|metamask|ledger(?:\s+live)?|kraken|trust\s?wallet|crypto\.com|kucoin|bybit|okx|trezor|exodus|btc markets|phantom wallet)\b/i;
  var CRYPTO_SCAM_CUE_RE = /\b(withdraw(?:al)?|api key|seed phrase|recovery phrase|secret phrase|mnemonic|private key|kyc|frozen|suspended|locked|restricted|unauthori[sz]ed|unusual login|suspicious|verify|confirm|sync|connect wallet|airdrop|claim|cancel|whitelist|new device|security alert|compromised|secure your wallet)\b/i;
  var SEED_PHRASE_NOUN_RE = /\b(seed phrase|recovery phrase|secret recovery phrase|secret phrase|mnemonic phrase|(?:12|24)[- ]?word (?:seed |recovery |secret )?phrase|private key)\b/i;
  var SEED_PHRASE_ACTION_RE = /\b(enter|share|send|provide|confirm|verify|submit|restore|sync|connect|validate|required|compromised|update|claim|unlock|secure|backup|back up|input|type)\b/i;
  var SEED_PHRASE_WARNING_RE = /\b(never|do not|don'?t)\s+(?:ever\s+)?(share|give|enter|send|reveal|disclose)\b/i;

  // WhatsApp / Telegram remote task & daily-pay job scams
  var MESSAGING_APP_BAIT_RE = /\b(whatsapp|what's app|whats app|telegram)\b|(?:\bwa\.me\/|\bt\.me\/)/i;
  var MESSAGING_APP_LINK_RE = /(?:\bwa\.me\/|\bt\.me\/)/i;
  var MESSAGING_APP_CONTACT_PROMPT_RE = /\b(?:message|contact|text|reach|add|reply|chat)\s+(?:me|us)\s+(?:on\s+)?(?:whatsapp|what's app|whats app|telegram)\b|\b(?:whatsapp|telegram)\s*[:：]?\s*(?:\+?\d{6,}|@\w+)/i;
  var JOB_RECRUITMENT_CUE_RE = /\b(part[- ]?time|remote (?:job|work|role|position|task|tasks)|online (?:job|work|task|tasks)|flexible (?:hours|work|job)|daily (?:pay|salary|income|wages|commission)|simple tasks?|app optimi[sz]ation|from\s+(?:\w+\s+)?hr\b|hr (?:department|manager|team|director|assistant)|recruiter|hiring|job offer|job opportunity|employment opportunity|saw your (?:resume|cv|profile))\b/i;
  var DAILY_PAY_BAIT_RE = /(?:(?:\$|aud|usd|gbp|cad|nzd|£|€)\s?\d{2,4}(?:\s?[-–to]+\s?(?:\$|aud|usd|gbp|cad|nzd|£|€)?\s?\d{2,4})?\s?(?:\/|\s?per\s?|\s?a\s?|\s?every\s?)?(?:day|daily|hr|hour|hourly|task)\b|\b(?:earn|make|income|salary|paid)\b.{0,30}\b(?:daily|per day|a day|per hour|an hour|every day)\b|\b\d{2,4}\s?[-–]\s?\d{2,4}\s?(?:aud|usd|gbp|cad|nzd)?\s?(?:daily|per day|\/day)\b)/i;
  var SHORT_HOURS_TASK_PITCH_RE = /\b(\d{1,2}\s*(?:[-–to]+\s*\d{1,2}\s*)?(?:mins?|minutes?|hrs?|hours?)\s*(?:a|per|\/)\s*day|few\s+(?:mins?|minutes?|hours?)\s+(?:a|per)\s+day|no\s+experience\s+(?:needed|required)|work\s+from\s+(?:your\s+)?phone|in\s+your\s+(?:spare|free)\s+time|flexible\s+(?:remote|online|part[- ]?time)\s+(?:job|work|tasks?|role|hours))\b/i;

  // Generic short-URL / high-risk TLD / punycode phishing trap (requires BOTH urgency + action)
  var GENERIC_URGENCY_RE = /\b(urgent|final notice|final warning|action required|immediate action|payment failed|billing (?:issue|problem|error|failed)|card declined|membership (?:suspended|expired|on hold)|subscription (?:suspended|expired|paused|cancelled|canceled)|unusual sign[- ]?in|security alert|account (?:issue|alert|notice|warning|suspended|locked|restricted)|overdue|pending (?:payment|refund|reward|prize)|you have won|claim your (?:prize|reward|bonus|refund|rebate))\b/i;
  var GENERIC_ACTION_RE = /\b(verify|confirm|update|click|tap|claim|pay|login|log[- ]?in|sign[- ]?in|restore|reactivate|unlock|resolve|review now|act now|avoid suspension|within 24)\b/i;

  var OTP_RE = /\b(netcode|one[- ]?time (code|password|pin)|verification code|security code|otp|\d{6} is your)\b/i;

  // Matches https://..., www...., or bare domain with lowercase TLD (not email, not "delivery.Please")
  var LINK_RE = /https?:\/\/[^\s<>\u201c\u201d\u2018\u2019"'()\[\]]+|\bwww\.[^\s<>\u201c\u201d\u2018\u2019"'()\[\]]+|(?<![@\w.-])[a-zA-Z0-9-]+(?:\.[a-zA-Z0-9-]+)*\.[a-z]{2,}(?![A-Za-z0-9@-])(?:\/[^\s<>\u201c\u201d\u2018\u2019"'()\[\]]*)?/g;
  var LINK_SCHEME_CI_RE = /https?:\/\/[^\s<>\u201c\u201d\u2018\u2019"'()\[\]]+|\bwww\.[^\s<>\u201c\u201d\u2018\u2019"'()\[\]]+/gi;
  var DEFANG_SCHEME_RE = /\bhxxp(s?):\/\//gi;
  var DEFANG_DOT_RE = /(?<=[A-Za-z0-9-])(?:\[\.\]|\(\.\)|\[dot\]|\(dot\))(?=[A-Za-z0-9-])/gi;

  var PRESETS = [
    {
      label: "Linkt toll scam",
      safe: false,
      sender: "+61 480 012 345",
      body: "Linkt: You have an unpaid toll of $6.85. Pay today to avoid a late fee: https://linkt-pay.top/au"
    },
    {
      label: "myGov / ATO homoglyph",
      safe: false,
      sender: "+61 491 220 184",
      body: "myG\u043ev: Your \u0410TO tax refund of $482.50 is ready. Verify your account now at https://my.g\u043ev.au/login"
    },
    {
      label: "CommBank fake alert",
      safe: false,
      sender: "+61 400 918 273",
      body: "CommBank Security: Your account has been suspended due to unusual activity. Confirm your details immediately: https://commbank-verify.xyz/login"
    },
    {
      label: "AusPost redelivery fee",
      safe: false,
      sender: "+61 423 881 019",
      body: "AusPost: Your parcel could not be delivered due to an unpaid postage fee of $2.99. Pay here to reschedule: https://auspost-fee.click/track"
    },
    {
      label: "\u201cHi Mum\u201d new number",
      safe: false,
      sender: "+61 478 334 902",
      body: "Hi Mum, my phone broke so this is my new number. Can you message me on WhatsApp when you see this?"
    },
    {
      label: "Legit CommBank NetCode",
      safe: true,
      sender: "CommBank",
      body: "CommBank NetCode: 849201 is your security code to log in. Never share this code with anyone. Not you? Call 13 2221."
    },
    {
      label: "Legit AusPost tracking",
      safe: true,
      sender: "AusPost",
      body: "AusPost: Your parcel from Melbourne is out for delivery today. Track it at https://auspo.st/3xK9mP2"
    }
  ];

  function isSuspiciousInvisible(cp) {
    return (
      cp === 0x00AD || cp === 0x034F || cp === 0x061C ||
      cp === 0x115F || cp === 0x1160 || cp === 0x17B4 || cp === 0x17B5 || cp === 0x180E ||
      (cp >= 0x200B && cp <= 0x200D) ||
      (cp >= 0x202A && cp <= 0x202E) ||
      (cp >= 0x2060 && cp <= 0x206F) ||
      cp === 0xFEFF
    );
  }

  function isBenignIgnorable(cp) {
    return (
      cp === 0x200E || cp === 0x200F ||
      (cp >= 0xFE00 && cp <= 0xFE0F) ||
      (cp >= 0xE0100 && cp <= 0xE01EF)
    );
  }

  function isCombiningDiacritic(cp) {
    return (
      (cp >= 0x0300 && cp <= 0x036F) ||
      (cp >= 0x1AB0 && cp <= 0x1AFF) ||
      (cp >= 0x1DC0 && cp <= 0x1DFF) ||
      (cp >= 0x20D0 && cp <= 0x20FF) ||
      (cp >= 0xFE20 && cp <= 0xFE2F)
    );
  }

  function normalizeText(raw) {
    var foldedParts = [];
    // Parallel per-UTF-16-code-unit provenance so homoglyph/invisible hosts are NEVER whitelisted.
    var sources = [];
    var hadInvisibleObfuscation = false;
    var hadConfusableObfuscation = false;
    var pendingInvisible = false;
    var count = 0;

    for (var idx = 0; idx < raw.length && count < MAX_SCAN_CHARS; ) {
      var cp = raw.codePointAt(idx);
      var step = cp > 0xFFFF ? 2 : 1;
      var ch = raw.slice(idx, idx + step);
      idx += step;
      count += 1;

      if (isSuspiciousInvisible(cp)) {
        hadInvisibleObfuscation = true;
        pendingInvisible = true;
        continue;
      }
      if (isBenignIgnorable(cp)) {
        continue;
      }
      if (cp < 128) {
        foldedParts.push(ch);
        sources.push({ raw: ch, isAscii: true, hadInvisibleBefore: pendingInvisible });
        pendingInvisible = false;
        continue;
      }
      if (isCombiningDiacritic(cp)) {
        hadConfusableObfuscation = true;
        if (sources.length > 0) {
          sources[sources.length - 1].isAscii = false;
          sources[sources.length - 1].raw += ch;
        }
        continue;
      }
      if (Object.prototype.hasOwnProperty.call(CONFUSABLES, ch)) {
        hadConfusableObfuscation = true;
        var mapped = CONFUSABLES[ch];
        for (var m = 0; m < mapped.length; m++) {
          sources.push({ raw: ch, isAscii: false, hadInvisibleBefore: m === 0 ? pendingInvisible : false });
        }
        foldedParts.push(mapped);
        pendingInvisible = false;
        continue;
      }
      if (cp >= 0xFF01 && cp <= 0xFF5E) {
        hadConfusableObfuscation = true;
        var asciiCh = String.fromCharCode(cp - 0xFEE0);
        foldedParts.push(asciiCh);
        sources.push({ raw: ch, isAscii: false, hadInvisibleBefore: pendingInvisible });
        pendingInvisible = false;
        continue;
      }

      // NFKD decomposes precomposed accented Latin (myGóv, Línkt, Hi Múm) & math alphanumeric fonts
      var compat = typeof ch.normalize === "function" ? ch.normalize("NFKD") : ch;
      var rep = "";
      var foldedAnyConfusable = false;
      for (var cIdx = 0; cIdx < compat.length; ) {
        var ccp = compat.codePointAt(cIdx);
        var cStep = ccp > 0xFFFF ? 2 : 1;
        var cch = compat.slice(cIdx, cIdx + cStep);
        cIdx += cStep;
        if (isCombiningDiacritic(ccp)) {
          foldedAnyConfusable = true;
          continue;
        }
        if (Object.prototype.hasOwnProperty.call(CONFUSABLES, cch)) {
          rep += CONFUSABLES[cch];
          foldedAnyConfusable = true;
        } else {
          rep += cch;
          if (ccp < 128 && cp >= 0x1D400 && cp <= 0x1D7FF) {
            foldedAnyConfusable = true;
          }
        }
      }
      if (foldedAnyConfusable) hadConfusableObfuscation = true;
      if (rep.length > 0) {
        for (var r = 0; r < rep.length; r++) {
          sources.push({ raw: ch, isAscii: false, hadInvisibleBefore: r === 0 ? pendingInvisible : false });
        }
        foldedParts.push(rep);
      }
      pendingInvisible = false;
    }

    var folded = foldedParts.join("");
    var hadDefangedLink = false;

    // Defang hxxp(s):// -> http(s):// (length-preserving 1-to-1)
    DEFANG_SCHEME_RE.lastIndex = 0;
    if (DEFANG_SCHEME_RE.test(folded)) {
      hadDefangedLink = true;
      folded = folded.replace(DEFANG_SCHEME_RE, function (match, s) {
        return "http" + (s || "") + "://";
      });
    }

    // Defang [.] / (.) / [dot] / (dot) -> . while keeping sources aligned
    DEFANG_DOT_RE.lastIndex = 0;
    var dotMatches = [];
    var dm;
    while ((dm = DEFANG_DOT_RE.exec(folded)) !== null) {
      dotMatches.push({ start: dm.index, end: dm.index + dm[0].length });
    }
    if (dotMatches.length > 0) {
      hadDefangedLink = true;
      for (var d = dotMatches.length - 1; d >= 0; d--) {
        var span = dotMatches[d];
        folded = folded.slice(0, span.start) + "." + folded.slice(span.end);
        var meta = sources[span.start] || { raw: ".", isAscii: true, hadInvisibleBefore: false };
        sources.splice(span.start, span.end - span.start, meta);
      }
    }

    return {
      folded: folded,
      sources: sources,
      hadInvisibleObfuscation: hadInvisibleObfuscation,
      hadConfusableObfuscation: hadConfusableObfuscation,
      hadDefangedLink: hadDefangedLink
    };
  }

  function isOfficialAsciiHost(host) {
    if (!/^[\x00-\x7F]+$/.test(host)) return false;
    var lower = host.toLowerCase();
    for (var i = 0; i < OFFICIAL_HOSTS.length; i++) {
      var o = OFFICIAL_HOSTS[i];
      if (lower === o || lower.slice(-(o.length + 1)) === "." + o) return true;
    }
    return false;
  }

  function isShortenerHost(host) {
    if (SHORTENER_HOSTS.has(host)) return true;
    var found = false;
    SHORTENER_HOSTS.forEach(function (s) {
      if (host.slice(-(s.length + 1)) === "." + s) found = true;
    });
    return found;
  }

  function hasHighRiskTLD(host) {
    var dot = host.lastIndexOf(".");
    if (dot === -1) return false;
    return HIGH_RISK_TLDS.has(host.slice(dot + 1));
  }

  function isBrandSpoofDomain(host, highRiskTLD) {
    for (var i = 0; i < OFFICIAL_LOOKALIKE_BASES.length; i++) {
      var base = OFFICIAL_LOOKALIKE_BASES[i];
      if (
        host.indexOf(base + ".") === 0 ||
        host.indexOf(base + "-") === 0 ||
        host.indexOf("." + base + ".") !== -1 ||
        host.indexOf("." + base + "-") !== -1
      ) {
        return true;
      }
    }

    var labels = host.split(".").filter(Boolean);
    if (labels.length < 2) return false;
    var bodyLabels = labels.slice(0, -1);
    var tokens = [];
    bodyLabels.forEach(function (lbl) {
      lbl.split("-").forEach(function (t) {
        if (t) tokens.push(t);
      });
    });

    var hasPhishToken = tokens.some(function (t) { return PHISHING_DOMAIN_TOKENS.has(t); });
    var hasHighSignalPhishToken = tokens.some(function (t) { return HIGH_SIGNAL_PHISHING_DOMAIN_TOKENS.has(t); });

    for (var b = 0; b < bodyLabels.length; b++) {
      var label = bodyLabels[b];
      for (var k = 0; k < DISTINCTIVE_BRANDS.length; k++) {
        var brand = DISTINCTIVE_BRANDS[k];
        if (label.indexOf(brand) !== -1) {
          if (highRiskTLD || hasPhishToken || label.length > brand.length) {
            var hasSubPhish = false;
            PHISHING_DOMAIN_TOKENS.forEach(function (pt) {
              if (pt.length >= 3 && label.indexOf(pt) !== -1) hasSubPhish = true;
            });
            if (highRiskTLD || hasPhishToken || hasSubPhish) {
              return true;
            }
          }
        }
      }
    }

    var hasShortBrand = tokens.some(function (t) { return SHORT_BRANDS.has(t); });
    if (hasShortBrand && ((highRiskTLD && hasPhishToken) || hasHighSignalPhishToken)) {
      return true;
    }

    return false;
  }

  function findLinkMatches(folded) {
    // Match case-insensitive http(s):// and www. as well as lowercase-TLD bare domains
    var spans = [];
    var m;

    LINK_SCHEME_CI_RE.lastIndex = 0;
    while ((m = LINK_SCHEME_CI_RE.exec(folded)) !== null) {
      spans.push({ start: m.index, end: m.index + m[0].length });
    }

    LINK_RE.lastIndex = 0;
    while ((m = LINK_RE.exec(folded)) !== null) {
      var s = m.index;
      var e = m.index + m[0].length;
      var overlaps = spans.some(function (sp) { return s < sp.end && e > sp.start; });
      if (!overlaps) spans.push({ start: s, end: e });
    }

    spans.sort(function (a, b) { return a.start - b.start; });
    return spans;
  }

  function extractLinks(norm) {
    var folded = norm.folded;
    var sources = norm.sources;
    var spans = findLinkMatches(folded);
    var results = [];
    var trailPunct = ".,;!)?:";

    for (var i = 0; i < spans.length; i++) {
      var start = spans[i].start;
      var end = spans[i].end;
      if (start < 0 || end > folded.length || end > sources.length) continue;

      var sub = folded.slice(start, end);
      var schemeIdx = sub.indexOf("://");
      if (schemeIdx !== -1) start += schemeIdx + 3;

      var hostEnd = start;
      while (hostEnd < end) {
        var ch = folded[hostEnd];
        if (ch === "/" || ch === "?" || ch === "#" || ch === "\u2014" || ch === "\u2013" || ch === "\u2026") {
          break;
        }
        hostEnd++;
      }
      end = hostEnd;

      var atIdx = folded.lastIndexOf("@", end - 1);
      if (atIdx >= start) start = atIdx + 1;

      var colonIdx = folded.indexOf(":", start);
      if (colonIdx !== -1 && colonIdx < end) end = colonIdx;

      while (end > start && trailPunct.indexOf(folded[end - 1]) !== -1) {
        end--;
      }
      if (end <= start) continue;

      var foldedHost = folded.slice(start, end).toLowerCase();
      if (!foldedHost || foldedHost.indexOf(".") === -1) continue;

      var rawHost = "";
      var hasNonASCII = false;
      var hasInvisibleInHost = false;
      for (var j = start; j < end; j++) {
        var meta = sources[j];
        if (!meta.isAscii) hasNonASCII = true;
        if (j > start && meta.hadInvisibleBefore) hasInvisibleInHost = true;
        rawHost += meta.raw;
      }
      rawHost = rawHost.toLowerCase();

      var isHomoglyphSpoof = hasNonASCII || hasInvisibleInHost;
      var isPunycode = foldedHost.indexOf("xn--") === 0 || foldedHost.indexOf(".xn--") !== -1;
      var official = !isHomoglyphSpoof && !isPunycode && isOfficialAsciiHost(foldedHost);
      var shortener = !official && isShortenerHost(foldedHost);
      var highRiskTLD = !official && hasHighRiskTLD(foldedHost);
      var homoglyphOfficialSpoof = isHomoglyphSpoof && isOfficialAsciiHost(foldedHost);
      var spoofsBrand = !official && (homoglyphOfficialSpoof || isBrandSpoofDomain(foldedHost, highRiskTLD));

      results.push({
        foldedHost: foldedHost,
        rawHost: rawHost,
        isHomoglyphSpoof: isHomoglyphSpoof,
        isPunycode: isPunycode,
        isOfficial: official,
        isShortener: shortener,
        isHighRiskTLD: highRiskTLD,
        spoofsBrand: spoofsBrand
      });
    }
    return results;
  }

  function stripLinks(folded, spans) {
    if (!spans.length) return folded;
    var out = "";
    var cursor = 0;
    for (var i = 0; i < spans.length; i++) {
      out += folded.slice(cursor, spans[i].start) + " ";
      cursor = spans[i].end;
    }
    out += folded.slice(cursor);
    return out;
  }

  function matchesFamilyImpersonation(folded) {
    var m = PARENT_GREETING_RE.exec(folded);
    if (!m) return false;
    var rest = folded.slice(m.index + m[0].length);
    if (!rest) return false;
    if (NEW_NUMBER_CUE_RE.test(rest)) return true;
    if (BROKEN_PHONE_CUE_RE.test(rest) && FAMILY_REDIRECT_OR_MONEY_RE.test(rest)) return true;
    return false;
  }

  function matchesJobTaskScam(folded, wording) {
    if (!MESSAGING_APP_BAIT_RE.test(folded)) return false;
    if (!JOB_RECRUITMENT_CUE_RE.test(wording)) return false;
    if (DAILY_PAY_BAIT_RE.test(wording)) return true;
    if (MESSAGING_APP_LINK_RE.test(folded)) return true;
    if (SHORT_HOURS_TASK_PITCH_RE.test(wording) && MESSAGING_APP_CONTACT_PROMPT_RE.test(folded)) return true;
    return false;
  }

  function appendLinkSignals(unofficialLinks, norm, signals) {
    if (unofficialLinks.some(function (l) { return l.isHomoglyphSpoof; })) {
      signals.push("Homoglyph domain detected");
    }
    if (unofficialLinks.some(function (l) { return l.isPunycode; })) {
      signals.push("Punycode domain (xn--)");
    }
    if (unofficialLinks.some(function (l) { return l.spoofsBrand; })) {
      signals.push("Brand-spoofed domain");
    }
    if (unofficialLinks.some(function (l) { return l.isShortener; })) {
      signals.push("Short-URL trap");
    }
    if (unofficialLinks.some(function (l) { return l.isHighRiskTLD; })) {
      signals.push("High-risk TLD");
    }
    if (norm.hadDefangedLink) {
      signals.push("Obfuscated link format");
    }
    if (norm.hadInvisibleObfuscation || norm.hadConfusableObfuscation) {
      if (signals.indexOf("Homoglyph domain detected") === -1) {
        signals.push("Obfuscated Unicode characters");
      }
    }
    if (unofficialLinks.length > 0) {
      var displayHost = unofficialLinks[0].isHomoglyphSpoof ? unofficialLinks[0].rawHost : unofficialLinks[0].foldedHost;
      signals.push("Unofficial link: " + displayHost);
    }
  }

  function evaluateSms(sender, rawBody) {
    var body = (rawBody || "").trim();
    if (!body) {
      return {
        verdict: "empty",
        title: "Enter a message to test",
        explanation: "Paste any SMS or click one of the presets above to see how Spamurai evaluates it locally.",
        signals: []
      };
    }

    var norm = normalizeText(body);
    var spans = findLinkMatches(norm.folded);
    var links = extractLinks(norm);
    var officialLinks = links.filter(function (l) { return l.isOfficial; });
    var unofficialLinks = links.filter(function (l) { return !l.isOfficial; });
    var wording = stripLinks(norm.folded, spans);

    // 1. "Hi Mum / Hi Dad" family impersonation (works even without a link)
    if (matchesFamilyImpersonation(norm.folded)) {
      var famSignals = ["Parent greeting + new/broken phone script"];
      if (norm.hadInvisibleObfuscation || norm.hadConfusableObfuscation) {
        famSignals.push("Obfuscated Unicode characters");
      }
      return {
        verdict: "junk",
        category: "familyImpersonation",
        title: "Junk \u2014 filed out of your inbox",
        explanation: "Matches a family impersonation script (\u201cHi Mum / Dad\u201d with a new or broken phone). Spamurai catches this even without a link.",
        signals: famSignals
      };
    }

    // 2. Crypto seed / recovery phrase theft (unless it is a safe "never share" warning with no unofficial link)
    if (SEED_PHRASE_NOUN_RE.test(wording) && SEED_PHRASE_ACTION_RE.test(wording)) {
      var isSafeWarning = unofficialLinks.length === 0 && SEED_PHRASE_WARNING_RE.test(wording);
      if (!isSafeWarning) {
        var cryptoSeedSignals = ["Crypto seed or recovery phrase request"];
        appendLinkSignals(unofficialLinks, norm, cryptoSeedSignals);
        return {
          verdict: "junk",
          category: "cryptoScam",
          title: "Junk \u2014 filed out of your inbox",
          explanation: unofficialLinks.length === 0
            ? "Asks for a crypto wallet seed or recovery phrase."
            : "Contains crypto seed-phrase harvesting wording with an unofficial link.",
          signals: cryptoSeedSignals
        };
      }
    }

    // 3. Unsolicited WhatsApp / Telegram remote task & daily-pay job scams (with or without link)
    if (matchesJobTaskScam(norm.folded, wording)) {
      var jobSignals = ["WhatsApp or Telegram remote job/task bait"];
      appendLinkSignals(unofficialLinks, norm, jobSignals);
      return {
        verdict: "junk",
        category: "jobTaskScam",
        title: "Junk \u2014 filed out of your inbox",
        explanation: "Matches an unsolicited remote-task or daily-pay job scam directing you to WhatsApp or Telegram.",
        signals: jobSignals
      };
    }

    // Remaining rules require at least one unofficial link so real OTPs, alerts & official links stay safe.
    if (unofficialLinks.length === 0) {
      if (officialLinks.length > 0) {
        return {
          verdict: "allow",
          category: "none",
          title: "Allowed \u2014 kept in your inbox",
          explanation: "Every link in this message goes to an official ASCII domain (" + officialLinks[0].foldedHost + "), so Spamurai lets it straight through.",
          signals: ["Official domain whitelisted: " + officialLinks[0].foldedHost]
        };
      }
      if (OTP_RE.test(norm.folded)) {
        return {
          verdict: "allow",
          category: "none",
          title: "Allowed \u2014 kept in your inbox",
          explanation: "Legitimate one-time security codes without unofficial links are never filtered to Junk.",
          signals: ["OTP / security code safe (no unofficial link)"]
        };
      }
      return {
        verdict: "allow",
        category: "none",
        title: "Allowed \u2014 kept in your inbox",
        explanation: "No scam pattern, impersonation script, or unofficial scam link was matched. Real texts stay untouched.",
        signals: ["No filter rule matched"]
      };
    }

    var hasSuspiciousLink = unofficialLinks.some(function (l) {
      return l.isHomoglyphSpoof || l.isPunycode || l.isShortener || l.isHighRiskTLD || l.spoofsBrand;
    });

    var matchedCategory = null;
    var signals = [];

    // 4. Gov / tax / tolls / fines / core account phishing phrases + cue-gated Medicare/NHS/PayID
    var govMatch =
      SCAM_PHRASES.some(function (re) { return re.test(wording); }) ||
      (MEDICARE_BRAND_RE.test(wording) && MEDICARE_CUE_RE.test(wording)) ||
      (NHS_BRAND_RE.test(wording) && NHS_CUE_RE.test(wording)) ||
      (PAYID_BRAND_RE.test(wording) && PAYID_CUE_RE.test(wording));
    if (govMatch) {
      matchedCategory = "govTaxTollFine";
      signals.push("Gov, tax, toll, fine or account-phishing wording");
    }

    // 5. Bank impersonation (cue-gated to prevent branch/meeting/invoice false positives)
    var bankMatch =
      (BANK_BRAND_RE.test(wording) && BANK_PHISHING_CUE_RE.test(wording)) ||
      (AMBIGUOUS_BANK_BRAND_RE.test(wording) && BANK_STRONG_FRAUD_CUE_RE.test(wording));
    if (bankMatch) {
      matchedCategory = matchedCategory || "bankImpersonation";
      signals.push("Bank impersonation + urgency cue");
    }

    // 6. Parcel & courier scams
    if (DELIVERY_RE.test(wording)) {
      if (PAYMENT_SIGNIN_RE.test(wording)) {
        matchedCategory = matchedCategory || "parcelDelivery";
        signals.push("Parcel wording + fee or credential request");
      } else if (hasSuspiciousLink && DELIVERY_ADDRESS_CUE_RE.test(wording)) {
        matchedCategory = matchedCategory || "parcelDelivery";
        signals.push("Parcel address-update lure + suspicious link");
      }
    }

    // 7. Crypto exchange / wallet impersonation
    if (CRYPTO_BRAND_RE.test(wording) && CRYPTO_SCAM_CUE_RE.test(wording)) {
      matchedCategory = matchedCategory || "cryptoScam";
      signals.push("Crypto exchange/wallet impersonation");
    }

    // 8. Homoglyph-spoofed official domain or explicit brand-spoofed domain (even with terse wording)
    if (unofficialLinks.some(function (l) { return l.spoofsBrand; })) {
      matchedCategory = matchedCategory || "brandSpoofLink";
    }

    // 9. Short-URL / high-risk TLD / punycode / homoglyph trap + generic urgency & action cue
    if (!matchedCategory && hasSuspiciousLink && GENERIC_URGENCY_RE.test(wording) && GENERIC_ACTION_RE.test(wording)) {
      matchedCategory = "shortLinkTrap";
      signals.push("Urgency and verification lure");
    }

    if (!matchedCategory) {
      return {
        verdict: "allow",
        category: "none",
        title: "Allowed \u2014 kept in your inbox",
        explanation: "Contains a link (" + unofficialLinks[0].foldedHost + "), but no scam wording or spoofed domain was detected. Ordinary links stay in your inbox.",
        signals: ["No filter rule matched"]
      };
    }

    appendLinkSignals(unofficialLinks, norm, signals);
    var reason = matchedCategory === "brandSpoofLink"
      ? "The link spoofs an official or known brand domain outside Spamurai\u2019s allowlist."
      : "Contains scam signals paired with a link outside Spamurai\u2019s list of official ASCII sites.";

    return {
      verdict: "junk",
      category: matchedCategory,
      title: "Junk \u2014 filed out of your inbox",
      explanation: reason,
      signals: signals
    };
  }

  function escapeHtml(str) {
    return str
      .replace(/&/g, "&amp;")
      .replace(/</g, "&lt;")
      .replace(/>/g, "&gt;")
      .replace(/"/g, "&quot;");
  }

  function mountDemo(root) {
    var uid = "sms-" + Math.random().toString(36).slice(2, 8);
    root.innerHTML =
      '<div class="demo-header">' +
        '<h3 style="margin:0">Try a message locally</h3>' +
        '<span class="local-badge"><span class="local-dot" aria-hidden="true"></span>Runs locally in your browser &middot; 0 network requests</span>' +
      '</div>' +
      '<p class="muted" style="margin-bottom:8px;font-size:.94rem">Tap a real-world example or paste your own text. Nothing leaves this tab &mdash; it works even in Aeroplane Mode.</p>' +
      '<div class="chip-row" role="group" aria-label="Sample SMS messages"></div>' +
      '<div class="demo-fields">' +
        '<div class="field">' +
          '<label for="' + uid + '-sender">Sender (optional)</label>' +
          '<input id="' + uid + '-sender" type="text" placeholder="e.g. +61 480 012 345 or AusPost" autocomplete="off">' +
        '</div>' +
        '<div class="field">' +
          '<label for="' + uid + '-body">Message text</label>' +
          '<textarea id="' + uid + '-body" placeholder="Paste a suspicious text message here..."></textarea>' +
        '</div>' +
      '</div>' +
      '<div class="demo-actions">' +
        '<button type="button" class="btn-primary" data-action="check">Check message</button>' +
        '<button type="button" class="btn-ghost" data-action="clear">Clear</button>' +
      '</div>' +
      '<div class="demo-result" aria-live="polite" hidden></div>' +
      '<p class="demo-disclaimer">Mirrors Spamurai v1.1\u2019s offline message engine. On your iPhone, your blocked numbers and Never block list are also checked first. No offline filter catches every scam text.</p>';

    var chipRow = root.querySelector(".chip-row");
    var senderEl = root.querySelector("#" + uid + "-sender");
    var bodyEl = root.querySelector("#" + uid + "-body");
    var resultEl = root.querySelector(".demo-result");

    function renderResult() {
      var res = evaluateSms(senderEl.value, bodyEl.value);
      resultEl.hidden = false;
      resultEl.className = "demo-result" + (res.verdict === "junk" ? " verdict-junk" : res.verdict === "allow" ? " verdict-allow" : "");
      var pillText = res.verdict === "junk" ? "Junk" : res.verdict === "allow" ? "Allowed" : "Ready";
      var tagsHtml = res.signals.length
        ? '<div class="signal-list">' + res.signals.map(function (s) {
            return '<span class="signal-tag">' + escapeHtml(s) + '</span>';
          }).join("") + '</div>'
        : "";
      resultEl.innerHTML =
        '<div class="verdict-row">' +
          '<span class="verdict-pill">' + pillText + '</span>' +
          '<strong>' + escapeHtml(res.title) + '</strong>' +
        '</div>' +
        '<p style="margin:0">' + escapeHtml(res.explanation) + '</p>' +
        tagsHtml;
    }

    PRESETS.forEach(function (preset) {
      var btn = document.createElement("button");
      btn.type = "button";
      btn.className = "chip" + (preset.safe ? " is-safe" : "");
      btn.textContent = preset.label;
      btn.addEventListener("click", function () {
        senderEl.value = preset.sender;
        bodyEl.value = preset.body;
        renderResult();
      });
      chipRow.appendChild(btn);
    });

    root.querySelector('[data-action="check"]').addEventListener("click", renderResult);
    root.querySelector('[data-action="clear"]').addEventListener("click", function () {
      senderEl.value = "";
      bodyEl.value = "";
      resultEl.hidden = true;
      bodyEl.focus();
    });

    senderEl.value = PRESETS[0].sender;
    bodyEl.value = PRESETS[0].body;
    renderResult();
  }

  if (typeof module !== "undefined" && module.exports) {
    module.exports = { evaluateSms: evaluateSms, PRESETS: PRESETS };
  }
  if (typeof window !== "undefined") {
    window.SpamuraiSmsDemo = { evaluateSms: evaluateSms, PRESETS: PRESETS };
  }
  if (typeof document !== "undefined") {
    document.addEventListener("DOMContentLoaded", function () {
      var nodes = document.querySelectorAll("[data-sms-demo]");
      for (var i = 0; i < nodes.length; i++) {
        mountDemo(nodes[i]);
      }
    });
  }
})();
