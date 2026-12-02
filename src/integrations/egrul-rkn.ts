import * as cheerio from "cheerio";

export interface CompanyLookupResult {
  inn: string;
  validChecksum: boolean;
  entityType: "legal" | "individual" | "invalid";
  companyName: string;
  ogrn: string;
  legalAddress: string;
  status: string;
  egrulSource: "dadata" | "egrul-nalog" | "checksum-only";
  rknStatus: "registered" | "not_found" | "unreachable";
  rknRegNumber: string;
  rknLookupUrl: string;
  egrulLookupUrl: string;
  note: string;
}

/**
 * Validates 10-digit (legal entity) or 12-digit (sole proprietor) Russian INN checksum.
 */
export function validateInnChecksum(innRaw: string): {
  valid: boolean;
  entityType: "legal" | "individual" | "invalid";
} {
  const inn = innRaw.trim();
  if (!/^\d{10}$|^\d{12}$/.test(inn)) {
    return { valid: false, entityType: "invalid" };
  }
  const d = inn.split("").map(Number) as number[];

  if (d.length === 10) {
    const weights = [2, 4, 10, 3, 5, 9, 4, 6, 8];
    const sum = weights.reduce((acc, w, i) => acc + w * d[i]!, 0);
    const check = (sum % 11) % 10;
    return {
      valid: check === d[9],
      entityType: check === d[9] ? "legal" : "invalid",
    };
  }

  const w11 = [7, 2, 4, 10, 3, 5, 9, 4, 6, 8];
  const w12 = [3, 7, 2, 4, 10, 3, 5, 9, 4, 6, 8];
  const sum11 = w11.reduce((acc, w, i) => acc + w * d[i]!, 0);
  const sum12 = w12.reduce((acc, w, i) => acc + w * d[i]!, 0);
  const c11 = (sum11 % 11) % 10;
  const c12 = (sum12 % 11) % 10;
  const ok = c11 === d[10] && c12 === d[11];
  return {
    valid: ok,
    entityType: ok ? "individual" : "invalid",
  };
}

/**
 * Validates 13-digit OGRN or 15-digit OGRNIP checksum.
 */
export function validateOgrnChecksum(ogrnRaw: string): boolean {
  const ogrn = ogrnRaw.trim();
  if (/^\d{13}$/.test(ogrn)) {
    const num = BigInt(ogrn.slice(0, 12));
    const check = Number((num % 11n) % 10n);
    return check === Number(ogrn[12]);
  }
  if (/^\d{15}$/.test(ogrn)) {
    const num = BigInt(ogrn.slice(0, 14));
    const check = Number((num % 13n) % 10n);
    return check === Number(ogrn[14]);
  }
  return false;
}

async function fetchDaDataParty(
  inn: string,
  apiKey: string,
): Promise<{
  companyName: string;
  ogrn: string;
  legalAddress: string;
  status: string;
} | null> {
  if (!apiKey) return null;
  const ctrl = new AbortController();
  const timer = setTimeout(() => ctrl.abort(), 5_000);
  try {
    const res = await fetch(
      "https://suggestions.dadata.ru/suggestions/api/4_1/rs/findById/party",
      {
        method: "POST",
        signal: ctrl.signal,
        headers: {
          "Content-Type": "application/json",
          Accept: "application/json",
          Authorization: `Token ${apiKey}`,
        },
        body: JSON.stringify({ query: inn, count: 1 }),
      },
    );
    if (!res.ok) return null;
    const data = (await res.json()) as {
      suggestions?: Array<{
        value?: string;
        data?: {
          ogrn?: string;
          address?: { unrestricted_value?: string; value?: string };
          state?: { status?: string };
        };
      }>;
    };
    const item = data.suggestions?.[0];
    if (!item?.data) return null;
    return {
      companyName: item.value ?? "",
      ogrn: item.data.ogrn ?? "",
      legalAddress:
        item.data.address?.unrestricted_value ?? item.data.address?.value ?? "",
      status: item.data.state?.status ?? "ACTIVE",
    };
  } catch {
    return null;
  } finally {
    clearTimeout(timer);
  }
}

async function checkRknRegistryLive(
  inn: string,
): Promise<{
  status: "registered" | "not_found" | "unreachable";
  regNumber: string;
}> {
  const ctrl = new AbortController();
  const timer = setTimeout(() => ctrl.abort(), 4_000);
  try {
    const url = `https://pd.rkn.gov.ru/operators-registry/operators-list/?act=search&name_full=&inn=${encodeURIComponent(inn)}&regn=`;
    const res = await fetch(url, {
      signal: ctrl.signal,
      headers: { "User-Agent": "Shield152/1.0" },
    });
    if (!res.ok) return { status: "unreachable", regNumber: "" };
    const html = await res.text();
    const $ = cheerio.load(html);
    const bodyText = $("body").text();
    const regMatch = bodyText.match(/\b(\d{2}-\d{2}-\d{5,7})\b/);
    if (regMatch?.[1]) {
      return { status: "registered", regNumber: regMatch[1] };
    }
    if (
      /ничего\s+не\s+найдено|записей\s+не\s+обнаружено|найдено:\s*0/i.test(
        bodyText,
      )
    ) {
      return { status: "not_found", regNumber: "" };
    }
    return { status: "unreachable", regNumber: "" };
  } catch {
    return { status: "unreachable", regNumber: "" };
  } finally {
    clearTimeout(timer);
  }
}

/**
 * Validates INN checksum, queries DaData (if configured) and RKN registry (when reachable from RU IP).
 */
export async function lookupCompanyAndRknByInn(
  rawInn: string,
  options: { dadataApiKey?: string; skipNetwork?: boolean } = {},
): Promise<CompanyLookupResult> {
  const inn = rawInn.trim();
  const check = validateInnChecksum(inn);
  const rknLookupUrl = `https://pd.rkn.gov.ru/operators-registry/operators-list/?act=search&inn=${encodeURIComponent(inn)}`;
  const egrulLookupUrl = "https://egrul.nalog.ru/";

  if (!check.valid) {
    return {
      inn,
      validChecksum: false,
      entityType: "invalid",
      companyName: "",
      ogrn: "",
      legalAddress: "",
      status: "INVALID_CHECKSUM",
      egrulSource: "checksum-only",
      rknStatus: "unreachable",
      rknRegNumber: "",
      rknLookupUrl,
      egrulLookupUrl,
      note: "Контрольная цифра ИНН не сходится. Проверьте правильность 10 или 12 цифр.",
    };
  }

  let companyName = "";
  let ogrn = "";
  let legalAddress = "";
  let status = "VALID_CHECKSUM";
  let egrulSource: CompanyLookupResult["egrulSource"] = "checksum-only";

  if (!options.skipNetwork && options.dadataApiKey) {
    const dadata = await fetchDaDataParty(inn, options.dadataApiKey);
    if (dadata) {
      companyName = dadata.companyName;
      ogrn = dadata.ogrn;
      legalAddress = dadata.legalAddress;
      status = dadata.status;
      egrulSource = "dadata";
    }
  }

  let rknRes: {
    status: "registered" | "not_found" | "unreachable";
    regNumber: string;
  } = {
    status: "unreachable",
    regNumber: "",
  };
  if (!options.skipNetwork) {
    rknRes = await checkRknRegistryLive(inn);
  }

  const notes: string[] = [];
  if (egrulSource === "checksum-only") {
    notes.push(
      "ИНН математически корректен. Для автозаполнения наименования и ОГРН укажите DADATA_API_KEY в .env.",
    );
  }
  if (rknRes.status === "unreachable") {
    notes.push(
      "Портал pd.rkn.gov.ru недоступен с текущего IP-адреса сервера (требуется российский IP или ручная сверка по ссылке).",
    );
  } else if (rknRes.status === "not_found") {
    notes.push(
      "Внимание: ИНН не найден в реестре операторов ПДн РКН (риск штрафа 100–300 тыс. ₽).",
    );
  } else {
    notes.push(`Найдена регистрация в реестре РКН: № ${rknRes.regNumber}.`);
  }

  return {
    inn,
    validChecksum: true,
    entityType: check.entityType,
    companyName,
    ogrn,
    legalAddress,
    status,
    egrulSource,
    rknStatus: rknRes.status,
    rknRegNumber: rknRes.regNumber,
    rknLookupUrl,
    egrulLookupUrl,
    note: notes.join(" "),
  };
}
