# Notices

## CreepJS

`collector/lies.js` adapts the prototype lie detection of CreepJS (`src/lies/index.ts`) at revision
10aa6724cd33a1015db1574211890518cd04f0cc, https://github.com/abrahamjuliot/creepjs. The lab's surface list also
follows CreepJS's. No CreepJS file is vendored; the adapted checks are rewritten for this collector.

MIT License

Copyright (c) 2021 abrahamjuliot

Permission is hereby granted, free of charge, to any person obtaining a copy of this software and associated
documentation files (the "Software"), to deal in the Software without restriction, including without limitation the
rights to use, copy, modify, merge, publish, distribute, sublicense, and/or sell copies of the Software, and to
permit persons to whom the Software is furnished to do so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in all copies or substantial portions of the
Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR IMPLIED, INCLUDING BUT NOT LIMITED TO THE
WARRANTIES OF MERCHANTABILITY, FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE AUTHORS OR
COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR
OTHERWISE, ARISING FROM, OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE SOFTWARE.

## Entropy data

`data/entropy.json` records numbers read from these papers; each entry names its source, table and row.

- A21: Andriamilanto, Allard, Le Guelvouit, Garel. A Large-scale Empirical Analysis of Browser Fingerprints
  Properties for Web Authentication. ACM Transactions on the Web 16(1), 2021. doi:10.1145/3478026
- GB18: Gómez-Boix, Laperdrix, Baudry. Hiding in the Crowd: an Analysis of the Effectiveness of Browser
  Fingerprinting at Large Scale. WWW 2018.
- AMI16: Laperdrix, Rudametkin, Baudry. Beauty and the Beast: Diverting modern web browsers to build unique browser
  fingerprints. IEEE S&P 2016, as tabulated in GB18.
- E10: Eckersley. How Unique Is Your Web Browser? PETS 2010.
