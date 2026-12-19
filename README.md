# RewardFF

Site público, painel admin e API do RewardFF, tudo num único Cloudflare Worker.

- `src/index.js` — API (jogador, anúncios premiados com verificação SSV do AdMob, roleta, saque, painel admin) e download do APK
- `public/` — site (`/`, `/termos`, `/privacidade`) e painel (`/admin`)
- `schema.sql` — esquema do D1 (já aplicado em `risoplay-db`)

## Publicar

```bash
npm install
npx wrangler login                       # conta "risoplay"
npx wrangler secret put TOKEN_SECRET     # texto aleatório longo (48+ caracteres)
npx wrangler secret put ADMIN_PASSWORD   # senha do painel /admin
npx wrangler deploy
```

Depois, em Workers & Pages > rewardff > Settings > Domains & Routes, adicione o domínio do site.

## APK

```bash
npx wrangler r2 object put rewardff-apk/RewardFF.apk --file ./app-release.apk --remote
```

O botão do site baixa `https://SEU-DOMINIO/download`.

## AdMob (obrigatório para os diamantes entrarem)

No bloco **premiado**: Editar > Verificação do lado do servidor > ativar e usar a URL

```
https://SEU-DOMINIO/api/ssv
```

Sem isso, nenhum anúncio credita diamantes, de propósito: o app não consegue se autopremiar.

## Proteção contra APK adulterado

Depois de assinar o APK de release, pegue o SHA-256 do certificado e grave como segredo:

```bash
keytool -list -v -keystore rewardff.jks -alias rewardff | grep SHA256
npx wrangler secret put APK_SHA256       # cole o valor (com ou sem ":")
```

O servidor passa a recusar qualquer cópia reassinada.

## Desenvolvimento local

```bash
npx wrangler d1 execute risoplay-db --local --file=schema.sql
npx wrangler dev --var ALLOW_TEST_REWARDS:1 --var TOKEN_SECRET:dev --var ADMIN_PASSWORD:dev
```

`ALLOW_TEST_REWARDS` aceita recompensas sem SSV (anúncios de teste não geram SSV). Em produção fica `"0"`.

## Preencher antes de publicar

- `public/privacidade.html` e `public/termos.html`: trocar `seu-email@exemplo.com` pelo e-mail de contato.
