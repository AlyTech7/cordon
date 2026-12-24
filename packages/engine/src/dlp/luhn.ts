export function digitsOnly(input: string): string {
  return input.replace(/\D+/g, "");
}

export function luhnValid(input: string): boolean {
  const digits = digitsOnly(input);
  if (digits.length < 13 || digits.length > 19) {
    return false;
  }
  let sum = 0;
  let alternate = false;
  for (let i = digits.length - 1; i >= 0; i -= 1) {
    const char = digits[i];
    if (char === undefined) {
      return false;
    }
    let n = char.charCodeAt(0) - 48;
    if (n < 0 || n > 9) {
      return false;
    }
    if (alternate) {
      n *= 2;
      if (n > 9) {
        n -= 9;
      }
    }
    sum += n;
    alternate = !alternate;
  }
  return sum % 10 === 0;
}

export function plausibleCardBrand(digits: string): boolean {
  if (/^4\d{12}(\d{3})?(\d{3})?$/.test(digits)) {
    return true;
  }
  if (/^5[1-5]\d{14}$/.test(digits) || /^2(2[2-9]\d|[3-6]\d{2}|7[01]\d|720)\d{12}$/.test(digits)) {
    return true;
  }
  if (/^3[47]\d{13}$/.test(digits)) {
    return true;
  }
  if (/^6(?:011|5\d{2}|4[4-9]\d)\d{12}$/.test(digits)) {
    return true;
  }
  if (/^3(?:0[0-5]|[68]\d)\d{11}$/.test(digits)) {
    return true;
  }
  if (/^35\d{14}$/.test(digits)) {
    return true;
  }
  return false;
}
