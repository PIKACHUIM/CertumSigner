import { defineConfig } from 'vitepress'

type LocaleUi = {
  title: string
  description: string
  navGuide: string
  navApi: string
  navClient: string
  navMore: string
  navReference: string
  navDownloads: string
  sidebarTitle: string
  sidebarGuide: string
  sidebarApi: string
  sidebarClient: string
  sidebarReference: string
  footerMessage: string
  prev: string
  next: string
  toc: string
  updated: string
}

type LocaleDef = {
  label: string
  lang: string
  link: string
  ui: LocaleUi
}

const localeDefs: Record<string, LocaleDef> = {
  en: {
    label: 'English',
    lang: 'en',
    link: '/en/',
    ui: {
      title: 'CertumSigner',
      description: 'HTTP signing proxy and C++ client for Certum SimplySign',
      navGuide: 'Guide',
      navApi: 'API',
      navClient: 'Client',
      navMore: 'More',
      navReference: 'Reference',
      navDownloads: 'Client downloads',
      sidebarTitle: 'Documentation',
      sidebarGuide: 'Overview & deployment',
      sidebarApi: 'API & scanning',
      sidebarClient: 'Client',
      sidebarReference: 'Reference',
      footerMessage: 'Released under AGPL-3.0-or-later',
      prev: 'Previous',
      next: 'Next',
      toc: 'On this page',
      updated: 'Last updated',
    },
  },
  'zh-TW': {
    label: '繁體中文',
    lang: 'zh-TW',
    link: '/zh-TW/',
    ui: {
      title: 'CertumSigner',
      description: 'Certum SimplySign 雲簽章代理與本機用戶端',
      navGuide: '指南',
      navApi: 'API',
      navClient: '用戶端',
      navMore: '更多',
      navReference: '參考',
      navDownloads: '下載用戶端',
      sidebarTitle: '文件',
      sidebarGuide: '概覽與部署',
      sidebarApi: 'API 與病毒掃描',
      sidebarClient: '用戶端',
      sidebarReference: '參考',
      footerMessage: '基於 AGPL-3.0-or-later 發布',
      prev: '上一頁',
      next: '下一頁',
      toc: '本頁目錄',
      updated: '最後更新',
    },
  },
  ja: {
    label: '日本語',
    lang: 'ja',
    link: '/ja/',
    ui: {
      title: 'CertumSigner',
      description: 'Certum SimplySign のクラウド署名プロキシと C++ クライアント',
      navGuide: 'ガイド',
      navApi: 'API',
      navClient: 'クライアント',
      navMore: 'その他',
      navReference: 'リファレンス',
      navDownloads: 'クライアントのダウンロード',
      sidebarTitle: 'ドキュメント',
      sidebarGuide: '概要とデプロイ',
      sidebarApi: 'API とウイルススキャン',
      sidebarClient: 'クライアント',
      sidebarReference: 'リファレンス',
      footerMessage: 'AGPL-3.0-or-later で公開',
      prev: '前へ',
      next: '次へ',
      toc: 'このページの目次',
      updated: '最終更新',
    },
  },
  ko: {
    label: '한국어',
    lang: 'ko',
    link: '/ko/',
    ui: {
      title: 'CertumSigner',
      description: 'Certum SimplySign 클라우드 서명 프록시와 C++ 클라이언트',
      navGuide: '가이드',
      navApi: 'API',
      navClient: '클라이언트',
      navMore: '더 보기',
      navReference: '참고',
      navDownloads: '클라이언트 다운로드',
      sidebarTitle: '문서',
      sidebarGuide: '개요 및 배포',
      sidebarApi: 'API 및 바이러스 검사',
      sidebarClient: '클라이언트',
      sidebarReference: '참고',
      footerMessage: 'AGPL-3.0-or-later로 배포',
      prev: '이전',
      next: '다음',
      toc: '이 페이지의 목차',
      updated: '마지막 업데이트',
    },
  },
  fr: {
    label: 'Français',
    lang: 'fr',
    link: '/fr/',
    ui: {
      title: 'CertumSigner',
      description: 'Proxy de signature cloud et client C++ pour Certum SimplySign',
      navGuide: 'Guide',
      navApi: 'API',
      navClient: 'Client',
      navMore: 'Plus',
      navReference: 'Référence',
      navDownloads: 'Téléchargements',
      sidebarTitle: 'Documentation',
      sidebarGuide: 'Présentation et déploiement',
      sidebarApi: 'API et analyse antivirus',
      sidebarClient: 'Client',
      sidebarReference: 'Référence',
      footerMessage: 'Publié sous AGPL-3.0-or-later',
      prev: 'Précédent',
      next: 'Suivant',
      toc: 'Sur cette page',
      updated: 'Dernière mise à jour',
    },
  },
  de: {
    label: 'Deutsch',
    lang: 'de',
    link: '/de/',
    ui: {
      title: 'CertumSigner',
      description: 'Cloud-Signatur-Proxy und C++-Client für Certum SimplySign',
      navGuide: 'Anleitung',
      navApi: 'API',
      navClient: 'Client',
      navMore: 'Mehr',
      navReference: 'Referenz',
      navDownloads: 'Client-Downloads',
      sidebarTitle: 'Dokumentation',
      sidebarGuide: 'Übersicht und Deployment',
      sidebarApi: 'API und Virenscan',
      sidebarClient: 'Client',
      sidebarReference: 'Referenz',
      footerMessage: 'Veröffentlicht unter AGPL-3.0-or-later',
      prev: 'Zurück',
      next: 'Weiter',
      toc: 'Auf dieser Seite',
      updated: 'Zuletzt aktualisiert',
    },
  },
  es: {
    label: 'Español',
    lang: 'es',
    link: '/es/',
    ui: {
      title: 'CertumSigner',
      description: 'Proxy de firma en la nube y cliente C++ para Certum SimplySign',
      navGuide: 'Guía',
      navApi: 'API',
      navClient: 'Cliente',
      navMore: 'Más',
      navReference: 'Referencia',
      navDownloads: 'Descargas',
      sidebarTitle: 'Documentación',
      sidebarGuide: 'Resumen y despliegue',
      sidebarApi: 'API y análisis antivirus',
      sidebarClient: 'Cliente',
      sidebarReference: 'Referencia',
      footerMessage: 'Publicado bajo AGPL-3.0-or-later',
      prev: 'Anterior',
      next: 'Siguiente',
      toc: 'En esta página',
      updated: 'Última actualización',
    },
  },
  it: {
    label: 'Italiano',
    lang: 'it',
    link: '/it/',
    ui: {
      title: 'CertumSigner',
      description: 'Proxy di firma cloud e client C++ per Certum SimplySign',
      navGuide: 'Guida',
      navApi: 'API',
      navClient: 'Client',
      navMore: 'Altro',
      navReference: 'Riferimento',
      navDownloads: 'Download',
      sidebarTitle: 'Documentazione',
      sidebarGuide: 'Panoramica e distribuzione',
      sidebarApi: 'API e scansione antivirus',
      sidebarClient: 'Client',
      sidebarReference: 'Riferimento',
      footerMessage: 'Rilasciato con AGPL-3.0-or-later',
      prev: 'Precedente',
      next: 'Successivo',
      toc: 'In questa pagina',
      updated: 'Ultimo aggiornamento',
    },
  },
  pt: {
    label: 'Português',
    lang: 'pt',
    link: '/pt/',
    ui: {
      title: 'CertumSigner',
      description: 'Proxy de assinatura na nuvem e cliente C++ para Certum SimplySign',
      navGuide: 'Guia',
      navApi: 'API',
      navClient: 'Cliente',
      navMore: 'Mais',
      navReference: 'Referência',
      navDownloads: 'Downloads',
      sidebarTitle: 'Documentação',
      sidebarGuide: 'Visão geral e implantação',
      sidebarApi: 'API e verificação antivírus',
      sidebarClient: 'Cliente',
      sidebarReference: 'Referência',
      footerMessage: 'Publicado sob AGPL-3.0-or-later',
      prev: 'Anterior',
      next: 'Próximo',
      toc: 'Nesta página',
      updated: 'Última atualização',
    },
  },
  ru: {
    label: 'Русский',
    lang: 'ru',
    link: '/ru/',
    ui: {
      title: 'CertumSigner',
      description: 'Прокси облачной подписи и C++-клиент для Certum SimplySign',
      navGuide: 'Руководство',
      navApi: 'API',
      navClient: 'Клиент',
      navMore: 'Ещё',
      navReference: 'Справка',
      navDownloads: 'Загрузки',
      sidebarTitle: 'Документация',
      sidebarGuide: 'Обзор и развертывание',
      sidebarApi: 'API и проверка антивирусом',
      sidebarClient: 'Клиент',
      sidebarReference: 'Справка',
      footerMessage: 'Лицензия AGPL-3.0-or-later',
      prev: 'Назад',
      next: 'Далее',
      toc: 'Содержание страницы',
      updated: 'Последнее обновление',
    },
  },
  pl: {
    label: 'Polski',
    lang: 'pl',
    link: '/pl/',
    ui: {
      title: 'CertumSigner',
      description: 'Proxy podpisywania w chmurze i klient C++ dla Certum SimplySign',
      navGuide: 'Przewodnik',
      navApi: 'API',
      navClient: 'Klient',
      navMore: 'Więcej',
      navReference: 'Dokumentacja',
      navDownloads: 'Pobieranie',
      sidebarTitle: 'Dokumentacja',
      sidebarGuide: 'Przegląd i wdrożenie',
      sidebarApi: 'API i skanowanie antywirusowe',
      sidebarClient: 'Klient',
      sidebarReference: 'Dokumentacja',
      footerMessage: 'Licencja AGPL-3.0-or-later',
      prev: 'Poprzednia',
      next: 'Następna',
      toc: 'Na tej stronie',
      updated: 'Ostatnia aktualizacja',
    },
  },
}

const releasesUrl = 'https://github.com/PIKACHUIM/CertumSigner/releases'

const locales: Record<string, any> = {}

for (const [code, def] of Object.entries(localeDefs)) {
  const ui = def.ui
  locales[code] = {
    label: def.label,
    lang: def.lang,
    link: def.link,
    title: ui.title,
    description: ui.description,
    themeConfig: {
      nav: [
        { text: ui.navGuide, link: `${def.link}guide/` },
        { text: ui.navApi, link: `${def.link}api/` },
        { text: ui.navClient, link: `${def.link}client/` },
        {
          text: ui.navMore,
          items: [
            { text: ui.navReference, link: `${def.link}reference/` },
            { text: ui.navDownloads, link: releasesUrl },
          ],
        },
      ],
      sidebar: [
        {
          text: ui.sidebarTitle,
          items: [
            { text: ui.sidebarGuide, link: `${def.link}guide/` },
            { text: ui.sidebarApi, link: `${def.link}api/` },
            { text: ui.sidebarClient, link: `${def.link}client/` },
            { text: ui.sidebarReference, link: `${def.link}reference/` },
          ],
        },
      ],
      footer: {
        message: ui.footerMessage,
        copyright: '© 2026 pikachuren',
      },
      docFooter: {
        prev: ui.prev,
        next: ui.next,
      },
      outline: {
        level: [2, 3],
        label: ui.toc,
      },
      lastUpdated: {
        text: ui.updated,
      },
    },
  }
}

export default defineConfig({
  lang: 'zh-CN',
  title: 'CertumSigner',
  description:
    '把 Certum SimplySign 云签名变成 HTTP 接口，再用 C++ 客户端给 PE / JAR / APK / PDF / Office / 内核模块与 Linux 包做签名',
  base: '/',
  rewrites: {
    'certum-api.md': 'certum-api/index.md',
  },
  sitemap: {
    hostname: 'https://certum.opkg.cn',
  },
  head: [
    ['link', { rel: 'icon', type: 'image/svg+xml', href: '/logo.svg' }],
    ['meta', { name: 'theme-color', content: '#3c8772' }],
  ],
  locales,
  themeConfig: {
    logo: '/logo.svg',
    nav: [
      { text: '指南', link: '/guide/' },
      { text: 'API', link: '/api/' },
      { text: '客户端', link: '/client/' },
      {
        text: '更多',
        items: [
          { text: 'Certum 协议逆向', link: '/certum-api/' },
          { text: '发布与版本', link: '/release' },
          { text: '验证状态', link: '/verify' },
          { text: '客户端下载', link: releasesUrl },
        ],
      },
    ],
    sidebar: {
      '/guide/': [
        {
          text: '指南',
          items: [
            { text: '项目介绍', link: '/guide/' },
            { text: '部署与配置', link: '/guide/deploy' },
            { text: '安全与限制', link: '/guide/security' },
          ],
        },
      ],
      '/api/': [
        {
          text: 'API',
          items: [
            { text: '接口参考', link: '/api/' },
            { text: '病毒查杀', link: '/api/scan' },
          ],
        },
      ],
      '/client/': [
        {
          text: '客户端',
          items: [
            { text: '下载与使用', link: '/client/' },
            { text: '从源码构建', link: '/client/build' },
          ],
        },
      ],
      '/certum-api/': [
        {
          text: '参考',
          items: [
            { text: 'Certum 协议逆向', link: '/certum-api/' },
            { text: '发布与版本', link: '/release' },
            { text: '验证状态', link: '/verify' },
          ],
        },
      ],
      '/reference/': [
        {
          text: '参考',
          items: [
            { text: 'Certum 协议逆向', link: '/certum-api/' },
            { text: '发布与版本', link: '/release' },
            { text: '验证状态', link: '/verify' },
          ],
        },
      ],
    },
    socialLinks: [
      { icon: 'github', link: 'https://github.com/PIKACHUIM/CertumSigner' },
    ],
    search: {
      provider: 'local',
    },
    footer: {
      message: '基于 AGPL-3.0-or-later 发布',
      copyright: '© 2026 pikachuren',
    },
    docFooter: {
      prev: '上一页',
      next: '下一页',
    },
    outline: {
      level: [2, 3],
      label: '本页目录',
    },
    lastUpdated: {
      text: '最后更新',
    },
  },
})
