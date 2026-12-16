package i18n

import "time"

// m is one message in all languages.
type m = map[Lang]string

// messages: keys ending in ".html" are trusted HTML (used with
// template.HTML); every other text is plain and gets escaped.
var messages = map[string]m{
	// ── Claim pages (/claim/{token}) ──────────────────────────────────────
	"claim.brand": {
		EN: "VPN access", CS: "VPN přístup", PL: "Dostęp VPN", ES: "Acceso VPN", ZH: "VPN 访问",
	},
	"claim.language": {
		EN: "Language", CS: "Jazyk", PL: "Język", ES: "Idioma", ZH: "语言",
	},
	"claim.sub": {
		EN: "One-time link · valid until %s",
		CS: "Jednorázový odkaz · platí do %s",
		PL: "Link jednorazowy · ważny do %s",
		ES: "Enlace de un solo uso · válido hasta %s",
		ZH: "一次性链接 · 有效期至 %s",
	},
	"claim.step1.title": {
		EN: "Install the WireGuard app.",
		CS: "Nainstalujte aplikaci WireGuard.",
		PL: "Zainstaluj aplikację WireGuard.",
		ES: "Instale la aplicación WireGuard.",
		ZH: "安装 WireGuard 应用。",
	},
	"claim.step1.text": {
		EN: "The official client is free for",
		CS: "Oficiální klient je zdarma pro",
		PL: "Oficjalny klient jest bezpłatny dla systemów",
		ES: "El cliente oficial es gratuito para",
		ZH: "官方客户端免费提供，支持",
	},
	"claim.step1.link": {
		EN: "Windows, macOS, Linux, Android and iOS",
		CS: "Windows, macOS, Linux, Android i iOS",
		PL: "Windows, macOS, Linux, Android i iOS",
		ES: "Windows, macOS, Linux, Android e iOS",
		ZH: "Windows、macOS、Linux、Android 和 iOS",
	},
	"claim.step1.end": {
		EN: ".", CS: ".", PL: ".", ES: ".", ZH: "。",
	},
	"claim.step2.title": {
		EN: "Create the configuration.",
		CS: "Vytvořte konfiguraci.",
		PL: "Utwórz konfigurację.",
		ES: "Cree la configuración.",
		ZH: "生成配置。",
	},
	"claim.step2.text.html": {
		EN: "The link works <strong>only once</strong>: the QR code and the file are shown only now, so have the app ready.",
		CS: "Odkaz funguje <strong>jen jednou</strong>: QR kód a soubor se zobrazí jen teď, mějte aplikaci připravenou.",
		PL: "Link działa <strong>tylko raz</strong>: kod QR i plik zostaną pokazane tylko teraz, więc przygotuj aplikację.",
		ES: "El enlace funciona <strong>solo una vez</strong>: el código QR y el archivo se muestran solo ahora, tenga la aplicación preparada.",
		ZH: "此链接<strong>只能使用一次</strong>：二维码和文件只会在现在显示，请先准备好应用。",
	},
	"claim.create": {
		EN: "Create configuration", CS: "Vytvořit konfiguraci", PL: "Utwórz konfigurację", ES: "Crear configuración", ZH: "生成配置",
	},
	"claim.keys_note": {
		EN: "The keys are created right in this browser. The private key never leaves your device and the server does not know it.",
		CS: "Klíče vzniknou přímo v tomto prohlížeči. Soukromý klíč neopustí vaše zařízení a server ho nezná.",
		PL: "Klucze powstają bezpośrednio w tej przeglądarce. Klucz prywatny nie opuszcza Twojego urządzenia i serwer go nie zna.",
		ES: "Las claves se generan en este mismo navegador. La clave privada nunca sale de su dispositivo y el servidor no la conoce.",
		ZH: "密钥直接在此浏览器中生成。私钥不会离开您的设备，服务器也无法得知。",
	},
	"claim.legacy.summary": {
		EN: "Not working? Use a configuration created by the server",
		CS: "Nefunguje to? Použít konfiguraci vytvořenou serverem",
		PL: "Nie działa? Użyj konfiguracji utworzonej przez serwer",
		ES: "¿No funciona? Usar una configuración creada por el servidor",
		ZH: "无法使用？改用服务器生成的配置",
	},
	"claim.legacy.text": {
		EN: "Fallback for older browsers. In this case the keys were created by the server.",
		CS: "Záložní cesta pro starší prohlížeče. Klíče v tomto případě vytvořil server.",
		PL: "Rozwiązanie zapasowe dla starszych przeglądarek. W tym przypadku klucze utworzył serwer.",
		ES: "Alternativa para navegadores antiguos. En este caso las claves las ha creado el servidor.",
		ZH: "适用于旧版浏览器的备用方式。此时密钥由服务器生成。",
	},
	"claim.legacy.button": {
		EN: "Show the configuration from the server",
		CS: "Zobrazit konfiguraci ze serveru",
		PL: "Pokaż konfigurację z serwera",
		ES: "Mostrar la configuración del servidor",
		ZH: "显示服务器生成的配置",
	},
	"claim.noscript": {
		EN: "JavaScript must be enabled to create the configuration.",
		CS: "Pro vytvoření konfigurace je potřeba zapnout JavaScript.",
		PL: "Aby utworzyć konfigurację, włącz JavaScript.",
		ES: "Para crear la configuración es necesario activar JavaScript.",
		ZH: "需要启用 JavaScript 才能生成配置。",
	},
	"claim.ready": {
		EN: "The configuration is ready.",
		CS: "Konfigurace je připravená.",
		PL: "Konfiguracja jest gotowa.",
		ES: "La configuración está lista.",
		ZH: "配置已就绪。",
	},
	"claim.qr_alt": {
		EN: "QR code with the WireGuard configuration",
		CS: "QR kód s konfigurací WireGuard",
		PL: "Kod QR z konfiguracją WireGuard",
		ES: "Código QR con la configuración de WireGuard",
		ZH: "包含 WireGuard 配置的二维码",
	},
	"claim.download": {
		EN: "Download .conf file", CS: "Stáhnout soubor .conf", PL: "Pobierz plik .conf", ES: "Descargar archivo .conf", ZH: "下载 .conf 文件",
	},
	"claim.show_config": {
		EN: "Show configuration text", CS: "Zobrazit text konfigurace", PL: "Pokaż treść konfiguracji", ES: "Mostrar el texto de la configuración", ZH: "显示配置文本",
	},
	"claim.warn_client": {
		EN: "The link is now used up and will not work again. The private key exists only on this page: close it after importing and do not forward it to anyone.",
		CS: "Odkaz je teď použitý a znovu nefunguje. Soukromý klíč existuje jen na této stránce: po importu ji zavřete a nikomu ji nepřeposílejte.",
		PL: "Link został wykorzystany i nie zadziała ponownie. Klucz prywatny istnieje tylko na tej stronie: po imporcie ją zamknij i nikomu jej nie przekazuj.",
		ES: "El enlace ya se ha usado y no volverá a funcionar. La clave privada solo existe en esta página: ciérrela tras importar la configuración y no la reenvíe a nadie.",
		ZH: "此链接已被使用，无法再次打开。私钥只存在于本页面：导入后请关闭页面，不要转发给任何人。",
	},
	"claim.warn_server": {
		EN: "The link is now used up and will not work again. Close this page after importing and do not forward it to anyone.",
		CS: "Odkaz je teď použitý a znovu nefunguje. Tuto stránku po importu zavřete a nikomu ji nepřeposílejte.",
		PL: "Link został wykorzystany i nie zadziała ponownie. Po imporcie zamknij tę stronę i nikomu jej nie przekazuj.",
		ES: "El enlace ya se ha usado y no volverá a funcionar. Cierre esta página tras importar la configuración y no la reenvíe a nadie.",
		ZH: "此链接已被使用，无法再次打开。导入后请关闭本页面，不要转发给任何人。",
	},
	"claim.howto.mobile.html": {
		EN: "<b>Phone or tablet:</b> in the WireGuard app tap <b>+</b> and choose <b>Scan from QR code</b>.",
		CS: "<b>Telefon nebo tablet:</b> v aplikaci WireGuard klepněte na <b>+</b> a zvolte <b>Naskenovat QR kód</b>.",
		PL: "<b>Telefon lub tablet:</b> w aplikacji WireGuard stuknij <b>+</b> i wybierz <b>Skanuj kod QR</b>.",
		ES: "<b>Teléfono o tableta:</b> en la aplicación WireGuard pulse <b>+</b> y elija <b>Escanear código QR</b>.",
		ZH: "<b>手机或平板：</b>在 WireGuard 应用中点按 <b>+</b>，然后选择<b>扫描二维码</b>。",
	},
	"claim.howto.desktop.html": {
		EN: "<b>Computer:</b> download the file and in the WireGuard app choose <b>Import tunnel(s) from file</b>.",
		CS: "<b>Počítač:</b> stáhněte soubor a v aplikaci WireGuard zvolte <b>Importovat tunel ze souboru</b>.",
		PL: "<b>Komputer:</b> pobierz plik i w aplikacji WireGuard wybierz <b>Importuj tunel(e) z pliku</b>.",
		ES: "<b>Ordenador:</b> descargue el archivo y en la aplicación WireGuard elija <b>Importar túnel(es) desde archivo</b>.",
		ZH: "<b>电脑：</b>下载文件，然后在 WireGuard 应用中选择<b>从文件导入隧道</b>。",
	},
	"claim.ask_admin": {
		EN: "Ask your VPN administrator for a new link.",
		CS: "Požádejte správce VPN o nový odkaz.",
		PL: "Poproś administratora VPN o nowy link.",
		ES: "Pida un nuevo enlace al administrador de la VPN.",
		ZH: "请联系 VPN 管理员获取新链接。",
	},
	"claim.err.generic.title": {
		EN: "Something went wrong", CS: "Něco se pokazilo", PL: "Coś poszło nie tak", ES: "Algo ha salido mal", ZH: "出错了",
	},
	"claim.err.generic.text": {
		EN: "An error occurred on the server. Please try again in a moment.",
		CS: "Na serveru došlo k chybě. Zkuste to prosím za chvíli znovu.",
		PL: "Na serwerze wystąpił błąd. Spróbuj ponownie za chwilę.",
		ES: "Se ha producido un error en el servidor. Inténtelo de nuevo en un momento.",
		ZH: "服务器发生错误，请稍后重试。",
	},
	"claim.err.gone.title": {
		EN: "This link is no longer valid", CS: "Odkaz už neplatí", PL: "Link jest już nieważny", ES: "El enlace ya no es válido", ZH: "链接已失效",
	},
	"claim.err.gone.text": {
		EN: "This link has already been used, has expired, or the administrator has disabled the access. Each link works only once.",
		CS: "Tento odkaz už byl použit, vypršela mu platnost, nebo správce přístup vypnul. Každý odkaz funguje jen jednou.",
		PL: "Ten link został już użyty, wygasł albo administrator wyłączył dostęp. Każdy link działa tylko raz.",
		ES: "Este enlace ya se ha usado, ha caducado o el administrador ha desactivado el acceso. Cada enlace funciona solo una vez.",
		ZH: "此链接已被使用、已过期，或管理员已停用该访问。每个链接只能使用一次。",
	},
	"claim.err.toomany.title": {
		EN: "Too many requests", CS: "Příliš mnoho požadavků", PL: "Zbyt wiele żądań", ES: "Demasiadas solicitudes", ZH: "请求过多",
	},
	"claim.err.toomany.text": {
		EN: "The server is receiving too many requests right now. Try opening the link again in a minute.",
		CS: "Server teď dostává příliš mnoho požadavků. Zkuste odkaz otevřít znovu za minutu.",
		PL: "Serwer otrzymuje teraz zbyt wiele żądań. Spróbuj otworzyć link ponownie za minutę.",
		ES: "El servidor está recibiendo demasiadas solicitudes. Intente abrir el enlace de nuevo dentro de un minuto.",
		ZH: "服务器当前收到的请求过多。请一分钟后再打开链接。",
	},
	"claim.err.invalid.title": {
		EN: "Invalid link", CS: "Neplatný odkaz", PL: "Nieprawidłowy link", ES: "Enlace no válido", ZH: "链接无效",
	},
	"claim.err.invalid.text": {
		EN: "This link is not valid. Check that you copied all of it.",
		CS: "Tento odkaz není platný. Zkontrolujte, že jste ho zkopírovali celý.",
		PL: "Ten link jest nieprawidłowy. Sprawdź, czy skopiowano go w całości.",
		ES: "Este enlace no es válido. Compruebe que lo ha copiado completo.",
		ZH: "此链接无效。请检查是否完整复制了链接。",
	},

	// Claim page script (passed to claim.js in data attributes).
	"claim.js.generating": {
		EN: "Generating keys…", CS: "Generuji klíče…", PL: "Generowanie kluczy…", ES: "Generando claves…", ZH: "正在生成密钥…",
	},
	"claim.js.keygen_failed": {
		EN: "The browser could not generate the keys: ", CS: "Prohlížeč nedokázal vygenerovat klíče: ", PL: "Przeglądarka nie mogła wygenerować kluczy: ", ES: "El navegador no ha podido generar las claves: ", ZH: "浏览器无法生成密钥：",
	},
	"claim.js.sending": {
		EN: "Sending public key…", CS: "Odesílám veřejný klíč…", PL: "Wysyłanie klucza publicznego…", ES: "Enviando la clave pública…", ZH: "正在发送公钥…",
	},
	"claim.js.network": {
		EN: "Network error, please try again.", CS: "Síťová chyba, zkuste to znovu.", PL: "Błąd sieci, spróbuj ponownie.", ES: "Error de red, inténtelo de nuevo.", ZH: "网络错误，请重试。",
	},
	"claim.js.error": {
		EN: "Error ", CS: "Chyba ", PL: "Błąd ", ES: "Error ", ZH: "错误 ",
	},
	"claim.js.retry": {
		EN: "Try again", CS: "Zkusit znovu", PL: "Spróbuj ponownie", ES: "Reintentar", ZH: "重试",
	},
	"claim.js.cannot_continue": {
		EN: "Cannot continue", CS: "Nelze pokračovat", PL: "Nie można kontynuować", ES: "No se puede continuar", ZH: "无法继续",
	},
	"claim.js.unsupported": {
		EN: "This browser cannot generate keys securely. Please use an up-to-date browser.",
		CS: "Tento prohlížeč neumí bezpečně vygenerovat klíče. Použijte aktuální prohlížeč.",
		PL: "Ta przeglądarka nie potrafi bezpiecznie wygenerować kluczy. Użyj aktualnej przeglądarki.",
		ES: "Este navegador no puede generar claves de forma segura. Use un navegador actualizado.",
		ZH: "此浏览器无法安全地生成密钥。请使用最新版浏览器。",
	},

	// Claim API errors (JSON answers to the claim page script).
	"claim.api.gone": {
		EN: "The link has already been used or has expired. Ask the administrator for a new one.",
		CS: "Odkaz už byl použit nebo vypršel. Požádejte správce o nový.",
		PL: "Link został już użyty lub wygasł. Poproś administratora o nowy.",
		ES: "El enlace ya se ha usado o ha caducado. Pida uno nuevo al administrador.",
		ZH: "链接已被使用或已过期。请向管理员索取新链接。",
	},
	"claim.api.forbidden": {
		EN: "Invalid link.", CS: "Neplatný odkaz.", PL: "Nieprawidłowy link.", ES: "Enlace no válido.", ZH: "链接无效。",
	},
	"claim.api.not_found": {
		EN: "This access no longer exists.", CS: "Přístup už neexistuje.", PL: "Ten dostęp już nie istnieje.", ES: "Este acceso ya no existe.", ZH: "此访问已不存在。",
	},
	"claim.api.failed": {
		EN: "The configuration could not be created, please try again later.",
		CS: "Konfiguraci se nepodařilo vytvořit, zkuste to později.",
		PL: "Nie udało się utworzyć konfiguracji, spróbuj ponownie później.",
		ES: "No se ha podido crear la configuración, inténtelo más tarde.",
		ZH: "无法生成配置，请稍后重试。",
	},
	"claim.api.bad_request": {
		EN: "Invalid request.", CS: "Neplatný požadavek.", PL: "Nieprawidłowe żądanie.", ES: "Solicitud no válida.", ZH: "请求无效。",
	},
	"claim.api.bad_key": {
		EN: "Invalid public key.", CS: "Neplatný veřejný klíč.", PL: "Nieprawidłowy klucz publiczny.", ES: "Clave pública no válida.", ZH: "公钥无效。",
	},
	"claim.api.key_in_use": {
		EN: "This key is already in use, reload the page and try again.",
		CS: "Tento klíč už je použit, obnovte stránku a zkuste to znovu.",
		PL: "Ten klucz jest już używany, odśwież stronę i spróbuj ponownie.",
		ES: "Esta clave ya está en uso, recargue la página e inténtelo de nuevo.",
		ZH: "此密钥已被使用，请刷新页面后重试。",
	},

	// ── E-mail and Threema messages ───────────────────────────────────────
	"msg.email.subject": {
		EN: "WireGuard VPN – configuration for %s",
		CS: "WireGuard VPN – konfigurace pro %s",
		PL: "WireGuard VPN – konfiguracja dla %s",
		ES: "WireGuard VPN – configuración para %s",
		ZH: "WireGuard VPN – %s 的配置",
	},
	"msg.email.intro": {
		EN: "Hello,\n\na WireGuard configuration is ready for your device: %s\n",
		CS: "Dobrý den,\n\nje pro vás připravena WireGuard konfigurace pro zařízení: %s\n",
		PL: "Dzień dobry,\n\nprzygotowano dla Ciebie konfigurację WireGuard dla urządzenia: %s\n",
		ES: "Hola:\n\nhay una configuración de WireGuard preparada para su dispositivo: %s\n",
		ZH: "您好：\n\n已为您的设备准备好 WireGuard 配置：%s\n",
	},
	"msg.email.link": {
		EN: "\nDownload the configuration or scan the QR code at this one-time link:\n%s\n",
		CS: "\nKonfiguraci si stáhněte nebo naskenujte QR kód na jednorázovém odkazu:\n%s\n",
		PL: "\nPobierz konfigurację lub zeskanuj kod QR pod tym jednorazowym linkiem:\n%s\n",
		ES: "\nDescargue la configuración o escanee el código QR en este enlace de un solo uso:\n%s\n",
		ZH: "\n请通过以下一次性链接下载配置或扫描二维码：\n%s\n",
	},
	"msg.email.valid": {
		EN: "(valid until %s, the link can be opened only once)\n",
		CS: "(platnost do %s, odkaz lze otevřít jen jednou)\n",
		PL: "(ważny do %s, link można otworzyć tylko raz)\n",
		ES: "(válido hasta %s, el enlace solo se puede abrir una vez)\n",
		ZH: "（有效期至 %s，链接只能打开一次）\n",
	},
	"msg.email.attached": {
		EN: "\nThe configuration is also attached. Delete this e-mail after importing it, it contains the private key.\n",
		CS: "\nKonfigurace je také v příloze. Po importu e-mail smažte, obsahuje privátní klíč.\n",
		PL: "\nKonfiguracja jest również w załączniku. Po imporcie usuń tę wiadomość, zawiera klucz prywatny.\n",
		ES: "\nLa configuración también va adjunta. Borre este correo después de importarla, contiene la clave privada.\n",
		ZH: "\n配置也已作为附件发送。导入后请删除此邮件，其中包含私钥。\n",
	},
	"msg.email.import": {
		EN: "\nImport the configuration into the WireGuard app.\n",
		CS: "\nKonfiguraci importujte do aplikace WireGuard.\n",
		PL: "\nZaimportuj konfigurację do aplikacji WireGuard.\n",
		ES: "\nImporte la configuración en la aplicación WireGuard.\n",
		ZH: "\n请将配置导入 WireGuard 应用。\n",
	},
	"msg.threema.ready": {
		EN: "Your configuration is ready.",
		CS: "Vaše konfigurace je připravena.",
		PL: "Twoja konfiguracja jest gotowa.",
		ES: "Su configuración está lista.",
		ZH: "您的配置已就绪。",
	},
	"msg.threema.link": {
		EN: "Download the configuration or scan the QR code:",
		CS: "Stáhněte si konfiguraci nebo naskenujte QR kód:",
		PL: "Pobierz konfigurację lub zeskanuj kod QR:",
		ES: "Descargue la configuración o escanee el código QR:",
		ZH: "下载配置或扫描二维码：",
	},
	"msg.threema.one_time": {
		EN: "The link can be used only once", CS: "Odkaz je jednorázový", PL: "Link jest jednorazowy", ES: "El enlace es de un solo uso", ZH: "链接仅可使用一次",
	},
	"msg.threema.valid": {
		EN: ", valid until %s", CS: ", platí do %s", PL: ", ważny do %s", ES: ", válido hasta %s", ZH: "，有效期至 %s",
	},

	// ── Generated client config ───────────────────────────────────────────
	"conf.mode": {
		EN: "Mode: %s (%s)", CS: "Režim: %s (%s)", PL: "Tryb: %s (%s)", ES: "Modo: %s (%s)", ZH: "模式：%s（%s）",
	},
	"conf.template": {
		EN: "Template: replace PrivateKey with the private key that belongs to the public key",
		CS: "Šablona: nahraď PrivateKey privátním klíčem, ze kterého vznikl veřejný klíč",
		PL: "Szablon: zastąp PrivateKey kluczem prywatnym, z którego powstał klucz publiczny",
		ES: "Plantilla: sustituya PrivateKey por la clave privada que corresponde a la clave pública",
		ZH: "模板：将 PrivateKey 替换为与以下公钥对应的私钥",
	},

	// ── Admin API messages ────────────────────────────────────────────────
	"api.keys_rotated": {
		EN: "Keys rotated. The user must download a new configuration.",
		CS: "Klíče obnoveny. Uživatel si musí stáhnout novou konfiguraci.",
		PL: "Klucze wymienione. Użytkownik musi pobrać nową konfigurację.",
		ES: "Claves renovadas. El usuario debe descargar una configuración nueva.",
		ZH: "密钥已更新。用户必须下载新的配置。",
	},
}

// dateLayouts are the date formats people expect in each language.
var dateLayouts = map[Lang]string{
	EN: "2 Jan 2006 15:04",
	CS: "2. 1. 2006 15:04",
	PL: "02.01.2006 15:04",
	ES: "02/01/2006 15:04",
	ZH: "2006-01-02 15:04",
}

// FormatTime formats t (in the server's local time zone) for language l.
func FormatTime(l Lang, t time.Time) string {
	return t.Local().Format(dateLayouts[Or(l)])
}

// FormatTimeZone is FormatTime with the time zone abbreviation appended.
func FormatTimeZone(l Lang, t time.Time) string {
	return t.Format(dateLayouts[Or(l)] + " MST")
}
