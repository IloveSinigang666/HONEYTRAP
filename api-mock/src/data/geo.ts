/** Synthetic source geography pool: plausible countries, cities, ASNs and /16 blocks. */

export interface GeoEntry {
  country: string;
  cc: string;
  city: string;
  lat: number;
  lon: number;
  asn: string;
  isp: string;
  blocks: string[];
  weight: number;
}

export const GEO_POOL: GeoEntry[] = [
  { country: 'United States', cc: 'US', city: 'New York', lat: 40.71, lon: -74.01, asn: 'AS14061', isp: 'DigitalOcean, LLC', blocks: ['64.225.', '159.65.', '167.71.', '206.189.'], weight: 10 },
  { country: 'United States', cc: 'US', city: 'Ashburn', lat: 39.04, lon: -77.49, asn: 'AS16509', isp: 'Amazon.com, Inc.', blocks: ['3.14.', '3.129.', '18.222.', '52.14.'], weight: 8 },
  { country: 'United States', cc: 'US', city: 'Dallas', lat: 32.78, lon: -96.8, asn: 'AS8075', isp: 'Microsoft Azure', blocks: ['20.42.', '20.62.', '40.76.', '104.43.'], weight: 6 },
  { country: 'United States', cc: 'US', city: 'Los Angeles', lat: 34.05, lon: -118.24, asn: 'AS20473', isp: 'The Constant Company (Vultr)', blocks: ['45.63.', '45.76.', '149.28.', '209.250.'], weight: 6 },
  { country: 'United States', cc: 'US', city: 'Chicago', lat: 41.88, lon: -87.63, asn: 'AS16509', isp: 'Amazon.com, Inc.', blocks: ['18.223.', '3.19.'], weight: 3 },
  { country: 'United States', cc: 'US', city: 'Seattle', lat: 47.61, lon: -122.33, asn: 'AS396982', isp: 'Google Cloud', blocks: ['34.82.', '34.127.', '35.230.'], weight: 3 },
  { country: 'China', cc: 'CN', city: 'Hangzhou', lat: 30.27, lon: 120.15, asn: 'AS4134', isp: 'Chinanet', blocks: ['1.119.', '115.29.', '61.164.'], weight: 12 },
  { country: 'China', cc: 'CN', city: 'Beijing', lat: 39.9, lon: 116.41, asn: 'AS4837', isp: 'China Unicom', blocks: ['36.96.', '42.99.', '61.135.', '123.113.'], weight: 9 },
  { country: 'China', cc: 'CN', city: 'Shenzhen', lat: 22.54, lon: 114.06, asn: 'AS58466', isp: 'Chinanet Guangdong', blocks: ['119.123.', '119.147.'], weight: 7 },
  { country: 'China', cc: 'CN', city: 'Shanghai', lat: 31.23, lon: 121.47, asn: 'AS4812', isp: 'China Telecom', blocks: ['101.87.', '116.226.', '180.168.'], weight: 8 },
  { country: 'Russia', cc: 'RU', city: 'Moscow', lat: 55.75, lon: 37.62, asn: 'AS49505', isp: 'Selectel Network', blocks: ['31.28.', '45.134.', '95.213.'], weight: 9 },
  { country: 'Russia', cc: 'RU', city: 'St. Petersburg', lat: 59.93, lon: 30.34, asn: 'AS200593', isp: 'Prospero LLC', blocks: ['5.188.', '45.146.', '176.113.'], weight: 7 },
  { country: 'Russia', cc: 'RU', city: 'Novosibirsk', lat: 55.03, lon: 82.92, asn: 'AS12389', isp: 'Rostelecom', blocks: ['31.173.', '95.161.'], weight: 3 },
  { country: 'Netherlands', cc: 'NL', city: 'Amsterdam', lat: 52.37, lon: 4.9, asn: 'AS60781', isp: 'LeaseWeb Netherlands', blocks: ['45.61.', '5.79.', '178.162.'], weight: 8 },
  { country: 'Germany', cc: 'DE', city: 'Frankfurt', lat: 50.11, lon: 8.68, asn: 'AS24940', isp: 'Hetzner Online GmbH', blocks: ['5.9.', '88.99.', '116.202.', '159.69.'], weight: 9 },
  { country: 'Germany', cc: 'DE', city: 'Falkenstein', lat: 50.47, lon: 12.37, asn: 'AS24940', isp: 'Hetzner Online GmbH', blocks: ['49.12.', '128.140.'], weight: 4 },
  { country: 'France', cc: 'FR', city: 'Roubaix', lat: 50.69, lon: 3.17, asn: 'AS16276', isp: 'OVH SAS', blocks: ['51.15.', '51.38.', '137.74.', '145.239.'], weight: 7 },
  { country: 'United Kingdom', cc: 'GB', city: 'London', lat: 51.51, lon: -0.13, asn: 'AS20473', isp: 'The Constant Company (Vultr)', blocks: ['45.77.', '108.61.'], weight: 4 },
  { country: 'Ukraine', cc: 'UA', city: 'Kyiv', lat: 50.45, lon: 30.52, asn: 'AS200000', isp: 'Hosting Ukraine LTD', blocks: ['91.219.', '176.107.'], weight: 6 },
  { country: 'Vietnam', cc: 'VN', city: 'Hanoi', lat: 21.03, lon: 105.85, asn: 'AS45899', isp: 'VNPT-Net', blocks: ['14.177.', '27.72.', '113.160.'], weight: 8 },
  { country: 'Vietnam', cc: 'VN', city: 'Ho Chi Minh City', lat: 10.82, lon: 106.63, asn: 'AS7552', isp: 'Viettel Group', blocks: ['42.115.', '42.119.', '118.70.'], weight: 6 },
  { country: 'India', cc: 'IN', city: 'Mumbai', lat: 19.08, lon: 72.88, asn: 'AS55836', isp: 'Reliance Jio Infocomm', blocks: ['49.36.', '49.37.', '132.154.'], weight: 7 },
  { country: 'India', cc: 'IN', city: 'Bengaluru', lat: 12.97, lon: 77.59, asn: 'AS9498', isp: 'Bharti Airtel', blocks: ['117.99.', '182.71.'], weight: 5 },
  { country: 'Brazil', cc: 'BR', city: 'São Paulo', lat: -23.55, lon: -46.63, asn: 'AS28573', isp: 'Claro NXT', blocks: ['168.90.', '177.16.', '179.185.'], weight: 6 },
  { country: 'Brazil', cc: 'BR', city: 'Fortaleza', lat: -3.73, lon: -38.52, asn: 'AS28573', isp: 'Claro NXT', blocks: ['45.160.', '168.227.'], weight: 3 },
  { country: 'South Korea', cc: 'KR', city: 'Seoul', lat: 37.57, lon: 126.98, asn: 'AS4766', isp: 'Korea Telecom', blocks: ['1.221.', '14.63.', '175.223.'], weight: 5 },
  { country: 'Iran', cc: 'IR', city: 'Tehran', lat: 35.69, lon: 51.39, asn: 'AS58224', isp: 'TCI (Iran Telecom)', blocks: ['2.176.', '5.106.', '89.32.'], weight: 6 },
  { country: 'Türkiye', cc: 'TR', city: 'Istanbul', lat: 41.01, lon: 28.98, asn: 'AS9121', isp: 'Türk Telekom', blocks: ['78.135.', '88.230.', '95.9.'], weight: 5 },
  { country: 'Indonesia', cc: 'ID', city: 'Jakarta', lat: -6.21, lon: 106.85, asn: 'AS7713', isp: 'Telkom Indonesia', blocks: ['36.89.', '112.215.', '118.136.'], weight: 5 },
  { country: 'Hong Kong', cc: 'HK', city: 'Hong Kong', lat: 22.32, lon: 114.17, asn: 'AS132203', isp: 'Tencent Cloud', blocks: ['43.128.', '43.129.', '129.226.'], weight: 6 },
  { country: 'Singapore', cc: 'SG', city: 'Singapore', lat: 1.35, lon: 103.82, asn: 'AS16509', isp: 'Amazon.com, Inc.', blocks: ['13.229.', '18.136.', '52.76.'], weight: 4 },
  { country: 'Canada', cc: 'CA', city: 'Toronto', lat: 43.65, lon: -79.38, asn: 'AS577', isp: 'Bell Canada', blocks: ['142.113.', '216.209.'], weight: 3 },
  { country: 'Romania', cc: 'RO', city: 'Bucharest', lat: 44.43, lon: 26.1, asn: 'AS9050', isp: 'Orange Romania', blocks: ['5.2.', '89.32.', '188.212.'], weight: 4 },
  { country: 'Poland', cc: 'PL', city: 'Warsaw', lat: 52.23, lon: 21.01, asn: 'AS197226', isp: 'Sprint S.A.', blocks: ['37.247.', '89.64.'], weight: 3 },
  { country: 'Mexico', cc: 'MX', city: 'Mexico City', lat: 19.43, lon: -99.13, asn: 'AS8151', isp: 'Uninet (Telmex)', blocks: ['189.203.', '201.141.'], weight: 3 },
  { country: 'Bangladesh', cc: 'BD', city: 'Dhaka', lat: 23.81, lon: 90.41, asn: 'AS58715', isp: 'Fiber@Home', blocks: ['103.108.', '113.11.'], weight: 3 },
  { country: 'Pakistan', cc: 'PK', city: 'Karachi', lat: 24.86, lon: 67.01, asn: 'AS17557', isp: 'PTCL', blocks: ['39.51.', '110.93.', '119.155.'], weight: 3 },
  { country: 'Thailand', cc: 'TH', city: 'Bangkok', lat: 13.75, lon: 100.5, asn: 'AS23969', isp: 'TOT Public Company', blocks: ['27.145.', '49.48.', '118.173.'], weight: 3 },
  { country: 'Philippines', cc: 'PH', city: 'Manila', lat: 14.6, lon: 120.98, asn: 'AS9299', isp: 'PLDT', blocks: ['112.198.', '180.190.'], weight: 3 },
  { country: 'Taiwan', cc: 'TW', city: 'Taipei', lat: 25.03, lon: 121.57, asn: 'AS3462', isp: 'HiNet (Chunghwa Telecom)', blocks: ['111.249.', '118.163.', '220.132.'], weight: 4 },
  { country: 'Japan', cc: 'JP', city: 'Tokyo', lat: 35.68, lon: 139.69, asn: 'AS2516', isp: 'KDDI Corporation', blocks: ['60.66.', '118.152.', '126.76.'], weight: 3 },
  { country: 'Australia', cc: 'AU', city: 'Sydney', lat: -33.87, lon: 151.21, asn: 'AS1221', isp: 'Telstra Corporation', blocks: ['1.128.', '203.214.'], weight: 2 },
  { country: 'South Africa', cc: 'ZA', city: 'Johannesburg', lat: -26.2, lon: 28.04, asn: 'AS37457', isp: 'Telkom SA', blocks: ['105.186.', '154.66.'], weight: 2 },
  { country: 'Nigeria', cc: 'NG', city: 'Lagos', lat: 6.52, lon: 3.37, asn: 'AS29465', isp: 'MTN Nigeria', blocks: ['105.112.', '197.210.'], weight: 3 },
  { country: 'Egypt', cc: 'EG', city: 'Cairo', lat: 30.04, lon: 31.24, asn: 'AS8452', isp: 'TE Data', blocks: ['41.68.', '156.205.'], weight: 3 },
  { country: 'Colombia', cc: 'CO', city: 'Bogotá', lat: 4.71, lon: -74.07, asn: 'AS10620', isp: 'Telmex Colombia', blocks: ['181.49.', '190.85.'], weight: 2 },
  { country: 'Chile', cc: 'CL', city: 'Santiago', lat: -33.45, lon: -70.67, asn: 'AS7004', isp: 'Entel Chile', blocks: ['190.96.', '200.113.'], weight: 2 },
  { country: 'Kazakhstan', cc: 'KZ', city: 'Almaty', lat: 43.24, lon: 76.89, asn: 'AS9198', isp: 'Kazakhtelecom', blocks: ['95.56.', '212.154.'], weight: 3 },
  { country: 'Moldova', cc: 'MD', city: 'Chișinău', lat: 47.01, lon: 28.86, asn: 'AS8926', isp: 'Moldtelecom', blocks: ['89.28.', '188.132.'], weight: 4 },
];
