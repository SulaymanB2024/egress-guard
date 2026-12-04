// Time zone and Intl. Fixed inputs, so differences come from the browser's locale data and settings.
import {hash, read} from "../util.js";

const FIXED = new Date(Date.UTC(2026, 0, 15, 13, 4, 5, 6));

export default async function localeSurface() {
  const dtf = Intl.DateTimeFormat().resolvedOptions();
  const locales = ["Collator", "NumberFormat", "PluralRules", "RelativeTimeFormat", "ListFormat", "Segmenter"]
    .map((name) => read(() => new Intl[name]().resolvedOptions().locale));
  return {
    timeZone: dtf.timeZone,
    timezoneOffsets: [new Date(2026, 0, 1).getTimezoneOffset(), new Date(2026, 6, 1).getTimezoneOffset()],
    dateTimeFormat: `${dtf.locale}|${dtf.calendar}|${dtf.numberingSystem}|${read(() => new Intl.DateTimeFormat(undefined, {hour: "numeric"}).resolvedOptions().hourCycle)}`,
    intlLocales: locales,
    formatted: hash([FIXED.toString(), FIXED.toLocaleString(), (1234567.891).toLocaleString(), read(() => new Intl.RelativeTimeFormat().format(-1, "day")),
      read(() => new Intl.DisplayNames(undefined, {type: "region"}).of("DE")), read(() => new Intl.ListFormat().format(["a", "b", "c"]))]),
    supportedValues: read(() => ["timeZone", "currency", "unit", "collation", "calendar", "numberingSystem"].map((k) => Intl.supportedValuesOf(k).length)),
  };
}
