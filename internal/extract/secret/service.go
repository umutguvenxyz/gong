package secret

// services secret ADINDA geciyorsa atama bulgusunun kategorisi "atama" yerine servis adi
// olur: algoliaApiKey -> [algolia], IYZICO_SECRET -> [iyzico]. Seviye degismez (isim + deger
// kurallari ayni). Bazi servislerin on yuz anahtarlari bilerek herkese aciktir (Algolia
// search key, reCAPTCHA site key, Stripe pk_): kategori neye bakilacagini gosterir.
var services = func() map[string]bool {
	m := map[string]bool{}
	for _, s := range []string{
		"algolia", "datadog", "heroku", "cloudflare", "okta", "sentry", "mapbox", "mailgun", "mailchimp",
		"sendgrid", "twilio", "stripe", "firebase", "supabase", "pusher", "intercom", "segment", "mixpanel",
		"amplitude", "hubspot", "zendesk", "contentful", "airtable", "auth0", "cloudinary", "recaptcha",
		"hcaptcha", "aws", "azure", "gcp", "github", "gitlab", "bitbucket", "slack", "discord", "telegram",
		"openai", "anthropic", "gemini", "paypal", "braintree", "square", "shopify", "razorpay", "iyzico",
		"paytr", "iyzipay", "onesignal", "braze", "newrelic", "bugsnag", "rollbar", "logrocket", "plaid",
		"salesforce", "dropbox", "twitter", "facebook", "linkedin", "cognito", "amplify", "vercel",
		"netlify", "digitalocean", "mongodb", "mongo", "postgres", "mysql", "redis", "elastic",
		"elasticsearch", "jira", "atlassian", "notion", "trello", "asana", "zoom", "agora", "pubnub",
		"ably", "mapquest", "tomtom", "here", "googlemaps", "gmaps", "youtube", "vimeo", "spotify",
		"klaviyo", "freshdesk", "crisp", "tawk", "livechat", "smartlook", "posthog", "launchdarkly",
		"optimizely", "split", "growthbook", "unleash", "clerk", "magic", "privy", "infura", "alchemy",
		"moralis", "etherscan", "coinbase", "binance", "huggingface", "replicate", "cohere", "pinecone",
	} {
		m[s] = true
	}
	return m
}()

// tek basina cok genel oldugu icin sadece ikili parca olarak sayilanlar ("here" + "api" degil)
var weakServices = map[string]bool{"here": true, "split": true, "magic": true, "segment": true, "square": true, "zoom": true}

// ServiceOf isim parcalarinda bilinen bir servis adi varsa onu dondurur.
func ServiceOf(name string) string {
	if name == "" {
		return ""
	}
	P := NameParts(name)
	for i, p := range P {
		if i+1 < len(P) && services[p+P[i+1]] {
			return p + P[i+1] // new+relic, google+maps
		}
		if services[p] && !weakServices[p] {
			return p
		}
	}
	return ""
}
