export type PlanId = "free" | "start" | "business" | "agency";
export type BillingCycle = "monthly" | "yearly";

export interface TariffPlan {
  id: PlanId;
  nameRu: string;
  description: string;
  monthlyPriceRub: number;
  yearlyPriceRub: number;
  sitesLimit: number;
  portalEnabled: boolean;
  monitorEnabled: boolean;
  whitelabelEnabled: boolean;
  features: string[];
}

export const TARIFF_PLANS: Record<PlanId, TariffPlan> = {
  free: {
    id: "free",
    nameRu: "Тестовый",
    description: "Для первичной проверки и подключения 1 сайта",
    monthlyPriceRub: 0,
    yearlyPriceRub: 0,
    sitesLimit: 1,
    portalEnabled: true,
    monitorEnabled: true,
    whitelabelEnabled: false,
    features: [
      "1 сайт под защитой shield.js",
      "Полный сканер 152-ФЗ, 41-ФЗ, 149-ФЗ",
      "Cookie-баннер и блокировка трекеров",
      "Мини-портал 41-ФЗ (базовый)",
    ],
  },
  start: {
    id: "start",
    nameRu: "Старт",
    description: "ИП, самозанятым и малому бизнесу с 1 сайтом",
    monthlyPriceRub: 1490,
    yearlyPriceRub: 14300,
    sitesLimit: 1,
    portalEnabled: true,
    monitorEnabled: true,
    whitelabelEnabled: false,
    features: [
      "1 сайт с полным пакетом документов РКН",
      "Неизменяемый журнал согласий (152-ФЗ)",
      "Мониторинг 24/7 + алерты в Telegram",
      "WordPress-плагин и доказательная папка",
    ],
  },
  business: {
    id: "business",
    nameRu: "Бизнес",
    description: "Клиникам, школам, e-commerce и сетям до 5 доменов",
    monthlyPriceRub: 3490,
    yearlyPriceRub: 33500,
    sitesLimit: 5,
    portalEnabled: true,
    monitorEnabled: true,
    whitelabelEnabled: false,
    features: [
      "До 5 сайтов в одном кабинете",
      "Защищённый мини-портал 41-ФЗ для клиентов",
      "Глубокий многостраничный аудит Политики",
      "Счета для юрлиц (УСН без НДС) + ЮKassa",
    ],
  },
  agency: {
    id: "agency",
    nameRu: "Агентство",
    description: "Веб-студиям, юристам и интеграторам (до 30 сайтов)",
    monthlyPriceRub: 9900,
    yearlyPriceRub: 95000,
    sitesLimit: 30,
    portalEnabled: true,
    monitorEnabled: true,
    whitelabelEnabled: true,
    features: [
      "До 30 клиентских сайтов",
      "White-Label отчёты под брендом студии",
      "Мультидоменный мониторинг 24/7 и webhook",
      "Приоритетные счета Б2Б и закрывающие документы",
    ],
  },
};

export function listTariffPlans(): TariffPlan[] {
  return [
    TARIFF_PLANS.free,
    TARIFF_PLANS.start,
    TARIFF_PLANS.business,
    TARIFF_PLANS.agency,
  ];
}

export function getTariffPlan(planId: string): TariffPlan | undefined {
  if (
    planId === "free" ||
    planId === "start" ||
    planId === "business" ||
    planId === "agency"
  ) {
    return TARIFF_PLANS[planId];
  }
  return undefined;
}

export function computePlanPriceRub(
  plan: TariffPlan,
  cycle: BillingCycle,
): number {
  return cycle === "yearly" ? plan.yearlyPriceRub : plan.monthlyPriceRub;
}
