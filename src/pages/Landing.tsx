// TODO (اليوم 2): Hero، المميزات، كيف يعمل، الخصوصية، Footer

import { Link } from 'react-router-dom';

export default function Landing() {
  return (
    <main className="p-6">
      <h1>كل دليل يحمل تفاصيل تستحق التقصّي</h1>
      <p>وثّق أدلتك الرقمية، اكتشف المؤشرات الأمنية، واحصل على تقرير واضح — في منصة واحدة.</p>
      <Link to="/intake">ابدأ تحليل دليل</Link>
      {/* TODO (اليوم 3): زر «جرّب تقصّي» — يجلب ملفات public/demo ويمررها على analyzeCase() */}
    </main>
  );
}
