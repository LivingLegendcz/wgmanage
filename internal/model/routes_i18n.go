package model

import "github.com/LivingLegendcz/wgmanage/internal/i18n"

type modeText struct {
	Label, Summary string
	Details        []string
}

// routeModeTexts are the explanations of the route modes in every UI
// language. English is the fallback for a missing translation.
var routeModeTexts = map[i18n.Lang]map[RouteMode]modeText{
	i18n.EN: {
		RouteFull: {
			Label:   "All traffic through the VPN, with kill switch",
			Summary: "Everything goes through the VPN. While the tunnel is up and the server is unreachable, there is no internet and nothing leaks outside the VPN.",
			Details: []string{
				"Through the VPN: all IPv4 and IPv6 traffic. The device reaches the internet with the server's IP address.",
				"Server or connection down: traffic is not let out anywhere else, there is no internet until the tunnel reconnects (nothing leaks outside the VPN).",
				"Windows: the WireGuard app turns on \"Block untunneled traffic\" (kill switch) by itself and also blocks the local network (printers, NAS). Traffic outside the VPN is blocked until you switch the tunnel off by hand.",
				"Android: to keep the kill switch even with the tunnel off, turn it on in the system: Settings → Network → VPN → WireGuard → Always-on VPN + Block connections without VPN.",
				"Linux, macOS, iOS: while the tunnel is on, everything goes into it. After you switch the tunnel off by hand, traffic goes out directly again.",
				"The server must have NAT enabled (nat_interface), otherwise the client has no internet.",
			},
		},
		RouteFullNoKill: {
			Label:   "All traffic through the VPN, without kill switch",
			Summary: "Everything goes through the VPN, but Windows blocks nothing and the local network stays reachable.",
			Details: []string{
				"Through the VPN: all IPv4 and IPv6 internet traffic (the default route is written as two halves 0.0.0.0/1 + 128.0.0.0/1, ::/1 + 8000::/1).",
				"The local network (LAN, printers, NAS) stays reachable directly, because its route is more specific.",
				"Server or connection down while the tunnel is on: no internet (traffic still heads into the tunnel).",
				"Tunnel switched off or the app crashes: traffic immediately goes out directly without the VPN, nothing is blocked.",
				"Windows: the kill switch (\"Block untunneled traffic\") is not turned on.",
				"The server must have NAT enabled (nat_interface), otherwise the client has no internet.",
			},
		},
		RouteFullLAN: {
			Label:   "Internet through the VPN, local network direct",
			Summary: "Internet goes through the VPN, private and local networks (home LAN, printers) go direct.",
			Details: []string{
				"Through the VPN: the internet (public IPv4 and IPv6 addresses), the VPN subnet and the networks behind the server from the network list.",
				"Direct: private networks 10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16, link-local and multicast, IPv6 fc00::/7 and fe80::/10. An office network in the 10.x or 192.168.x range that should go through the VPN must therefore be added to the networks.",
				"Server or connection down while the tunnel is on: no internet, the local network works.",
				"Tunnel switched off: everything goes direct. The Windows kill switch is not turned on.",
				"Useful for a laptop on someone else's network where you want to print or reach a NAS.",
				"The server must have NAT enabled (nat_interface), otherwise the client has no internet.",
			},
		},
		RouteSplit: {
			Label:   "VPN network only (split tunnel)",
			Summary: "Only traffic to the VPN and the networks behind it goes through the VPN. Internet goes direct.",
			Details: []string{
				"Through the VPN: the VPN subnet, the networks set on the interface and on the peer, and the networks behind the other peers of this interface (site-to-site, e.g. a home LAN behind a router).",
				"Direct: everything else, mainly the regular internet. The device reaches the internet with its own IP.",
				"Server or connection down: only the VPN networks stop working, the internet keeps working.",
				"A kill switch makes no sense here and is not turned on.",
				"Mind DNS: if the interface's DNS server is reachable only through the VPN, internet names stop resolving too when the tunnel is down.",
				"The server needs no NAT to the internet, only routing to the internal networks.",
			},
		},
		RouteCustom: {
			Label:   "Custom network list",
			Summary: "Exactly the networks you set on the peer go through the VPN. Nothing is added.",
			Details: []string{
				"Through the VPN: only the listed networks (CIDR), e.g. 10.10.0.0/24, 192.168.1.0/24. The VPN subnet is not added automatically, list it if the client needs it.",
				"Direct: everything else.",
				"If you list 0.0.0.0/0 or ::/0, it behaves like a full tunnel and Windows turns the kill switch on.",
			},
		},
	},
	i18n.CS: {
		RouteFull: {
			Label:   "Veškerý provoz přes VPN, s kill switchem",
			Summary: "Všechno jde přes VPN. Když tunel běží a server je nedostupný, internet nejde a nic neuteče mimo VPN.",
			Details: []string{
				"Přes VPN: veškerý IPv4 i IPv6 provoz. Do internetu zařízení vystupuje s IP adresou serveru.",
				"Spadne server nebo spojení: provoz se nikam jinam nepustí, internet nejde, dokud se tunel nespojí (nic neuteče mimo VPN).",
				"Windows: aplikace WireGuard sama zapne „Block untunneled traffic“ (kill switch) a zablokuje i místní síť (tiskárny, NAS). Provoz mimo VPN je zakázaný, dokud tunel ručně nevypneš.",
				"Android: kill switch i po vypnutí tunelu zapneš v systému: Nastavení → Síť → VPN → WireGuard → Trvalá VPN + Blokovat připojení bez VPN.",
				"Linux, macOS, iOS: dokud je tunel zapnutý, jde všechno do něj. Po ručním vypnutí tunelu jde provoz zase napřímo.",
				"Server musí mít zapnutý NAT (nat_interface), jinak klient nebude mít internet.",
			},
		},
		RouteFullNoKill: {
			Label:   "Veškerý provoz přes VPN, bez kill switche",
			Summary: "Všechno jde přes VPN, ale Windows nic neblokuje a místní síť zůstane dostupná.",
			Details: []string{
				"Přes VPN: veškerý IPv4 i IPv6 provoz do internetu (výchozí trasa je zapsaná jako dvě poloviny 0.0.0.0/1 + 128.0.0.0/1, ::/1 + 8000::/1).",
				"Místní síť (LAN, tiskárny, NAS) zůstává dostupná napřímo, protože její trasa je přesnější.",
				"Spadne server nebo spojení, ale tunel je zapnutý: internet nejde (provoz dál míří do tunelu).",
				"Tunel vypneš nebo aplikace spadne: provoz jde hned napřímo bez VPN, nic se neblokuje.",
				"Windows: kill switch („Block untunneled traffic“) se nezapne.",
				"Server musí mít zapnutý NAT (nat_interface), jinak klient nebude mít internet.",
			},
		},
		RouteFullLAN: {
			Label:   "Internet přes VPN, místní síť napřímo",
			Summary: "Internet jde přes VPN, soukromé a místní sítě (domácí LAN, tiskárny) napřímo.",
			Details: []string{
				"Přes VPN: internet (veřejné IPv4 a IPv6 adresy), podsíť VPN a sítě za serverem z výčtu sítí.",
				"Napřímo: soukromé sítě 10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16, link-local a multicast, IPv6 fc00::/7 a fe80::/10. Firemní síť v rozsahu 10.x nebo 192.168.x, která má jít přes VPN, proto přidej do sítí.",
				"Spadne server nebo spojení, ale tunel je zapnutý: internet nejde, místní síť funguje.",
				"Tunel vypneš: všechno jde napřímo. Kill switch na Windows se nezapne.",
				"Hodí se pro notebook v cizí síti, kde chceš tisknout nebo vidět NAS.",
				"Server musí mít zapnutý NAT (nat_interface), jinak klient nebude mít internet.",
			},
		},
		RouteSplit: {
			Label:   "Jen VPN síť (split tunnel)",
			Summary: "Přes VPN jde jen provoz do VPN a do sítí za ní. Internet jde napřímo.",
			Details: []string{
				"Přes VPN: podsíť VPN, sítě zadané u interface a u peera a sítě za ostatními peery tohoto interface (site-to-site, např. domácí LAN za routerem).",
				"Napřímo: všechno ostatní, hlavně běžný internet. Zařízení vystupuje do internetu se svou vlastní IP.",
				"Spadne server nebo spojení: nejdou jen VPN sítě, internet funguje dál.",
				"Kill switch nemá smysl a nezapne se.",
				"Pozor na DNS: když je u interface DNS server dostupný jen přes VPN, při výpadku tunelu nepřeloží ani internetové adresy.",
				"Server nepotřebuje NAT do internetu, jen směrování do vnitřních sítí.",
			},
		},
		RouteCustom: {
			Label:   "Vlastní výčet sítí",
			Summary: "Přes VPN jdou přesně sítě, které zadáš u peera. Nic se nepřidává.",
			Details: []string{
				"Přes VPN: jen zadané sítě (CIDR), např. 10.10.0.0/24, 192.168.1.0/24. Podsíť VPN se nepřidává sama, zadej ji, pokud ji klient potřebuje.",
				"Napřímo: všechno ostatní.",
				"Zadáš-li 0.0.0.0/0 nebo ::/0, chová se to jako plný tunel a Windows zapne kill switch.",
			},
		},
	},
	i18n.PL: {
		RouteFull: {
			Label:   "Cały ruch przez VPN, z kill switchem",
			Summary: "Wszystko idzie przez VPN. Gdy tunel działa, a serwer jest niedostępny, internet nie działa i nic nie wycieka poza VPN.",
			Details: []string{
				"Przez VPN: cały ruch IPv4 i IPv6. Urządzenie wychodzi do internetu z adresem IP serwera.",
				"Awaria serwera lub połączenia: ruch nie jest wypuszczany nigdzie indziej, internet nie działa, dopóki tunel się nie połączy (nic nie wycieka poza VPN).",
				"Windows: aplikacja WireGuard sama włącza „Block untunneled traffic” (kill switch) i blokuje też sieć lokalną (drukarki, NAS). Ruch poza VPN jest zablokowany, dopóki ręcznie nie wyłączysz tunelu.",
				"Android: kill switch działający także po wyłączeniu tunelu włączysz w systemie: Ustawienia → Sieć → VPN → WireGuard → Stały VPN + Blokuj połączenia bez VPN.",
				"Linux, macOS, iOS: dopóki tunel jest włączony, wszystko idzie przez niego. Po ręcznym wyłączeniu tunelu ruch znów idzie bezpośrednio.",
				"Serwer musi mieć włączony NAT (nat_interface), inaczej klient nie będzie miał internetu.",
			},
		},
		RouteFullNoKill: {
			Label:   "Cały ruch przez VPN, bez kill switcha",
			Summary: "Wszystko idzie przez VPN, ale Windows niczego nie blokuje, a sieć lokalna pozostaje dostępna.",
			Details: []string{
				"Przez VPN: cały ruch IPv4 i IPv6 do internetu (trasa domyślna jest zapisana jako dwie połowy 0.0.0.0/1 + 128.0.0.0/1, ::/1 + 8000::/1).",
				"Sieć lokalna (LAN, drukarki, NAS) pozostaje dostępna bezpośrednio, bo jej trasa jest bardziej szczegółowa.",
				"Awaria serwera lub połączenia przy włączonym tunelu: internet nie działa (ruch nadal kieruje się do tunelu).",
				"Wyłączysz tunel lub aplikacja się zawiesi: ruch od razu idzie bezpośrednio bez VPN, nic nie jest blokowane.",
				"Windows: kill switch („Block untunneled traffic”) nie zostanie włączony.",
				"Serwer musi mieć włączony NAT (nat_interface), inaczej klient nie będzie miał internetu.",
			},
		},
		RouteFullLAN: {
			Label:   "Internet przez VPN, sieć lokalna bezpośrednio",
			Summary: "Internet idzie przez VPN, sieci prywatne i lokalne (domowy LAN, drukarki) bezpośrednio.",
			Details: []string{
				"Przez VPN: internet (publiczne adresy IPv4 i IPv6), podsieć VPN i sieci za serwerem z listy sieci.",
				"Bezpośrednio: sieci prywatne 10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16, link-local i multicast, IPv6 fc00::/7 i fe80::/10. Sieć firmową w zakresie 10.x lub 192.168.x, która ma iść przez VPN, dodaj więc do listy sieci.",
				"Awaria serwera lub połączenia przy włączonym tunelu: internet nie działa, sieć lokalna działa.",
				"Wyłączysz tunel: wszystko idzie bezpośrednio. Kill switch w Windows się nie włącza.",
				"Przydatne dla laptopa w obcej sieci, gdzie chcesz drukować lub widzieć NAS.",
				"Serwer musi mieć włączony NAT (nat_interface), inaczej klient nie będzie miał internetu.",
			},
		},
		RouteSplit: {
			Label:   "Tylko sieć VPN (split tunnel)",
			Summary: "Przez VPN idzie tylko ruch do VPN i do sieci za nią. Internet idzie bezpośrednio.",
			Details: []string{
				"Przez VPN: podsieć VPN, sieci podane przy interfejsie i przy peerze oraz sieci za pozostałymi peerami tego interfejsu (site-to-site, np. domowy LAN za routerem).",
				"Bezpośrednio: wszystko inne, głównie zwykły internet. Urządzenie wychodzi do internetu z własnym IP.",
				"Awaria serwera lub połączenia: nie działają tylko sieci VPN, internet działa dalej.",
				"Kill switch nie ma tu sensu i nie zostanie włączony.",
				"Uwaga na DNS: jeśli serwer DNS interfejsu jest dostępny tylko przez VPN, przy awarii tunelu nie będą rozwiązywane nawet adresy internetowe.",
				"Serwer nie potrzebuje NAT do internetu, tylko routingu do sieci wewnętrznych.",
			},
		},
		RouteCustom: {
			Label:   "Własna lista sieci",
			Summary: "Przez VPN idą dokładnie te sieci, które podasz przy peerze. Nic nie jest dodawane.",
			Details: []string{
				"Przez VPN: tylko podane sieci (CIDR), np. 10.10.0.0/24, 192.168.1.0/24. Podsieć VPN nie jest dodawana automatycznie, podaj ją, jeśli klient jej potrzebuje.",
				"Bezpośrednio: wszystko inne.",
				"Jeśli podasz 0.0.0.0/0 lub ::/0, działa to jak pełny tunel i Windows włączy kill switch.",
			},
		},
	},
	i18n.ES: {
		RouteFull: {
			Label:   "Todo el tráfico por la VPN, con kill switch",
			Summary: "Todo pasa por la VPN. Si el túnel está activo y el servidor no responde, no hay internet y nada sale fuera de la VPN.",
			Details: []string{
				"Por la VPN: todo el tráfico IPv4 e IPv6. El dispositivo sale a internet con la dirección IP del servidor.",
				"Caída del servidor o de la conexión: el tráfico no sale por ningún otro sitio y no hay internet hasta que el túnel se reconecte (nada sale fuera de la VPN).",
				"Windows: la aplicación WireGuard activa por sí sola «Block untunneled traffic» (kill switch) y bloquea también la red local (impresoras, NAS). El tráfico fuera de la VPN queda bloqueado hasta que desactive el túnel manualmente.",
				"Android: para mantener el kill switch incluso con el túnel desactivado, actívelo en el sistema: Ajustes → Red → VPN → WireGuard → VPN siempre activa + Bloquear conexiones sin VPN.",
				"Linux, macOS, iOS: mientras el túnel está activo, todo pasa por él. Tras desactivarlo manualmente, el tráfico vuelve a salir directamente.",
				"El servidor debe tener NAT activado (nat_interface); de lo contrario, el cliente no tendrá internet.",
			},
		},
		RouteFullNoKill: {
			Label:   "Todo el tráfico por la VPN, sin kill switch",
			Summary: "Todo pasa por la VPN, pero Windows no bloquea nada y la red local sigue accesible.",
			Details: []string{
				"Por la VPN: todo el tráfico IPv4 e IPv6 hacia internet (la ruta por defecto se escribe como dos mitades 0.0.0.0/1 + 128.0.0.0/1, ::/1 + 8000::/1).",
				"La red local (LAN, impresoras, NAS) sigue accesible directamente, porque su ruta es más específica.",
				"Caída del servidor o de la conexión con el túnel activo: no hay internet (el tráfico sigue yendo al túnel).",
				"Si desactiva el túnel o la aplicación falla: el tráfico sale de inmediato directamente sin VPN, no se bloquea nada.",
				"Windows: el kill switch («Block untunneled traffic») no se activa.",
				"El servidor debe tener NAT activado (nat_interface); de lo contrario, el cliente no tendrá internet.",
			},
		},
		RouteFullLAN: {
			Label:   "Internet por la VPN, red local directa",
			Summary: "Internet pasa por la VPN; las redes privadas y locales (LAN doméstica, impresoras) van directas.",
			Details: []string{
				"Por la VPN: internet (direcciones IPv4 e IPv6 públicas), la subred de la VPN y las redes detrás del servidor de la lista de redes.",
				"Directo: las redes privadas 10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16, link-local y multicast, IPv6 fc00::/7 y fe80::/10. Por eso, una red de empresa en el rango 10.x o 192.168.x que deba pasar por la VPN hay que añadirla a las redes.",
				"Caída del servidor o de la conexión con el túnel activo: no hay internet, la red local funciona.",
				"Si desactiva el túnel: todo va directo. El kill switch de Windows no se activa.",
				"Útil para un portátil en una red ajena donde quiere imprimir o ver un NAS.",
				"El servidor debe tener NAT activado (nat_interface); de lo contrario, el cliente no tendrá internet.",
			},
		},
		RouteSplit: {
			Label:   "Solo la red VPN (split tunnel)",
			Summary: "Por la VPN pasa solo el tráfico hacia la VPN y las redes detrás de ella. Internet va directo.",
			Details: []string{
				"Por la VPN: la subred de la VPN, las redes indicadas en la interfaz y en el peer, y las redes detrás de los demás peers de esta interfaz (site-to-site, p. ej. una LAN doméstica detrás de un router).",
				"Directo: todo lo demás, sobre todo el internet normal. El dispositivo sale a internet con su propia IP.",
				"Caída del servidor o de la conexión: solo dejan de funcionar las redes VPN, internet sigue funcionando.",
				"Un kill switch no tiene sentido aquí y no se activa.",
				"Cuidado con el DNS: si el servidor DNS de la interfaz solo es accesible por la VPN, al caer el túnel tampoco se resolverán las direcciones de internet.",
				"El servidor no necesita NAT hacia internet, solo enrutamiento hacia las redes internas.",
			},
		},
		RouteCustom: {
			Label:   "Lista de redes propia",
			Summary: "Por la VPN pasan exactamente las redes que indique en el peer. No se añade nada.",
			Details: []string{
				"Por la VPN: solo las redes indicadas (CIDR), p. ej. 10.10.0.0/24, 192.168.1.0/24. La subred de la VPN no se añade sola; indíquela si el cliente la necesita.",
				"Directo: todo lo demás.",
				"Si indica 0.0.0.0/0 o ::/0, se comporta como un túnel completo y Windows activa el kill switch.",
			},
		},
	},
	i18n.ZH: {
		RouteFull: {
			Label:   "所有流量走 VPN（带断网保护）",
			Summary: "所有流量都经过 VPN。隧道开启但服务器不可达时，无法上网，也不会有流量绕过 VPN。",
			Details: []string{
				"经 VPN：所有 IPv4 和 IPv6 流量。设备以服务器的 IP 地址访问互联网。",
				"服务器或连接中断：流量不会从其他途径发出，在隧道重新连接前无法上网（不会有流量绕过 VPN）。",
				"Windows：WireGuard 应用会自动开启“Block untunneled traffic”（断网保护），并同时阻止本地网络（打印机、NAS）。在手动关闭隧道之前，VPN 之外的流量都被禁止。",
				"Android：如需在关闭隧道后仍保持断网保护，请在系统中开启：设置 → 网络 → VPN → WireGuard → 始终开启的 VPN + 屏蔽未使用 VPN 的连接。",
				"Linux、macOS、iOS：隧道开启时，所有流量都进入隧道。手动关闭隧道后，流量恢复直连。",
				"服务器必须开启 NAT（nat_interface），否则客户端无法上网。",
			},
		},
		RouteFullNoKill: {
			Label:   "所有流量走 VPN（无断网保护）",
			Summary: "所有流量都经过 VPN，但 Windows 不会阻止任何流量，本地网络仍可访问。",
			Details: []string{
				"经 VPN：所有访问互联网的 IPv4 和 IPv6 流量（默认路由写成两半：0.0.0.0/1 + 128.0.0.0/1，::/1 + 8000::/1）。",
				"本地网络（局域网、打印机、NAS）仍可直接访问，因为其路由更精确。",
				"隧道开启时服务器或连接中断：无法上网（流量仍然发往隧道）。",
				"关闭隧道或应用崩溃：流量立即直连，不经 VPN，不会被阻止。",
				"Windows：不会开启断网保护（“Block untunneled traffic”）。",
				"服务器必须开启 NAT（nat_interface），否则客户端无法上网。",
			},
		},
		RouteFullLAN: {
			Label:   "互联网走 VPN，本地网络直连",
			Summary: "互联网流量经过 VPN，私有和本地网络（家庭局域网、打印机）直连。",
			Details: []string{
				"经 VPN：互联网（公网 IPv4 和 IPv6 地址）、VPN 子网以及网络列表中服务器后面的网络。",
				"直连：私有网络 10.0.0.0/8、172.16.0.0/12、192.168.0.0/16、链路本地和组播地址，IPv6 fc00::/7 和 fe80::/10。因此，位于 10.x 或 192.168.x 范围且需要走 VPN 的公司网络，请加入网络列表。",
				"隧道开启时服务器或连接中断：无法上网，本地网络正常。",
				"关闭隧道：所有流量直连。Windows 不会开启断网保护。",
				"适合在他人网络中使用、又需要打印或访问 NAS 的笔记本电脑。",
				"服务器必须开启 NAT（nat_interface），否则客户端无法上网。",
			},
		},
		RouteSplit: {
			Label:   "仅 VPN 网络（分流隧道）",
			Summary: "只有发往 VPN 及其后方网络的流量经过 VPN，互联网直连。",
			Details: []string{
				"经 VPN：VPN 子网、接口和 peer 上设置的网络，以及该接口其他 peer 后方的网络（站点到站点，例如路由器后的家庭局域网）。",
				"直连：其他所有流量，主要是普通互联网。设备以自身 IP 访问互联网。",
				"服务器或连接中断：只有 VPN 网络不可用，互联网照常工作。",
				"此模式下断网保护没有意义，不会开启。",
				"注意 DNS：如果接口的 DNS 服务器只能通过 VPN 访问，隧道中断时连互联网域名也无法解析。",
				"服务器无需到互联网的 NAT，只需路由到内部网络。",
			},
		},
		RouteCustom: {
			Label:   "自定义网络列表",
			Summary: "只有您在 peer 上填写的网络经过 VPN，不会自动添加任何网络。",
			Details: []string{
				"经 VPN：仅填写的网络（CIDR），例如 10.10.0.0/24、192.168.1.0/24。VPN 子网不会自动添加，如客户端需要请自行填写。",
				"直连：其他所有流量。",
				"如果填写 0.0.0.0/0 或 ::/0，效果等同于全隧道，Windows 会开启断网保护。",
			},
		},
	},
}
