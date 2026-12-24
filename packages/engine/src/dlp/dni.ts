const DNI_LETTERS = "TRWAGMYFPDXBNJZSQVHLCKE";

export function spanishControlLetter(numericBody: string): string | undefined {
  if (!/^\d{8}$/.test(numericBody)) {
    return undefined;
  }
  const index = Number.parseInt(numericBody, 10) % 23;
  return DNI_LETTERS[index];
}

export function dniValid(input: string): boolean {
  const compact = input.replace(/[\s-]/g, "").toUpperCase();
  const match = /^(\d{8})([A-Z])$/.exec(compact);
  if (match === null || match[1] === undefined || match[2] === undefined) {
    return false;
  }
  return spanishControlLetter(match[1]) === match[2];
}

export function nieValid(input: string): boolean {
  const compact = input.replace(/[\s-]/g, "").toUpperCase();
  const match = /^([XYZ])(\d{7})([A-Z])$/.exec(compact);
  if (
    match === null ||
    match[1] === undefined ||
    match[2] === undefined ||
    match[3] === undefined
  ) {
    return false;
  }
  const prefix = match[1] === "X" ? "0" : match[1] === "Y" ? "1" : "2";
  return spanishControlLetter(`${prefix}${match[2]}`) === match[3];
}

export function spanishIdValid(input: string): boolean {
  return dniValid(input) || nieValid(input);
}
