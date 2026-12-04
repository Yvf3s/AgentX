// Flat ESLint config using the Next 16 preset (eslint-config-next exports flat
// configs at ".", "./core-web-vitals", "./typescript").
import next from "eslint-config-next";

export default [
  ...next,
  { ignores: ["node_modules/**", ".next/**", "out/**", "e2e/**", "next-env.d.ts"] },
];
