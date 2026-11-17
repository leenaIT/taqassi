تقصّي | TAQASSI

Digital Evidence Documentation & Security Analysis Platform

من الدليل إلى المعلومة الأمنية

1. فكرة المشروع — Project Overview

تقصّي منصة ويب عربية متخصصة في توثيق الأدلة الرقمية وتحليلها أمنيًا، تساعد المحققين الرقميين والمحللين الأمنيين والمطورين على فحص الملفات واستخراج معلوماتها واكتشاف المؤشرات الأمنية المحتملة، ثم إنشاء تقرير موحد يوثّق الدليل ونتائج تحليله.

تجمع المنصة بين ثلاثة مجالات رئيسية:

- Digital Forensics: توثيق الأدلة الرقمية، حساب البصمات الرقمية، واستخراج بيانات الملفات.
- Security Analysis: تحليل سجلات الأنظمة والتطبيقات واكتشاف الأنشطة المشبوهة.
- Application Security: تحليل الكود المصدري بحثًا عن ممارسات برمجية غير آمنة، مع ربط بعض النتائج بضوابط الهيئة الوطنية للأمن السيبراني (NCA).(للحين مو اكيد نربط مع nca)

وتعتمد المنصة على مبدأ Privacy by Design؛ بحيث تتم معالجة الملفات محليًا داخل متصفح المستخدم دون رفع محتوياتها إلى خادم خارجي.

الهدف ليس بناء نظام تحقيق جنائي متكامل، وإنما تقديم أداة بسيطة وعملية تجمع توثيق الدليل وتحليله وإعداد تقرير عنه في مكان واحد.

2\. المشكلة التي يعالجها المشروع — Problem Statement

عند التعامل مع الأدلة الرقمية، قد يحتاج المحلل الأمني إلى استخدام عدة أدوات منفصلة لتنفيذ مهام مختلفة.

مثلًا، إذا استلم المحلل ملفًا مشبوهًا، فقد يحتاج إلى:

1. استخدام أداة لحساب SHA-256 والتحقق من سلامة الملف.
2. استخدام أداة أخرى لمعرفة النوع الحقيقي للملف واستخراج Metadata.
3. استخدام أدوات مختلفة لتحليل Logs أو Source Code.
4. مراجعة مراجع أمنية لمعرفة علاقة النتائج بالضوابط ذات الصلة.
5. توثيق جميع النتائج يدويًا في تقرير.

هذا التشتت يزيد الجهد المطلوب، ويجعل ربط نتائج التحليل بالدليل الأصلي أكثر صعوبة.

الحل: منصة واحدة تسمح للمستخدم برفع الدليل محليًا، توثيقه، اختيار التحليل المناسب لنوعه، وعرض النتائج في تقرير منظم.





3\. آلية عمل المنصة — Workflow 

01 — Evidence Intake

اختيار الملف وإدخال معلومات القضية

02 — Evidence Documentation

Hash · File Type · Metadata

03 — Security Analysis

Image · Log · Code Analysis

04 —(  مو اكيد المابنق نسويه )  Security Findings & NCA Mapping

الملاحظات الأمنية، مستوى الخطورة، والتوصيات

05 — Evidence Analysis Report

تقرير PDF يوثق الدليل ونتائج التحليل

4\. مميزات المشروع بالتفصيل — Core Features

الميزة الأولى: توثيق الأدلة الرقمية — Evidence Documentation

هذه الميزة مستوحاة من فكرة توثيق الأدلة في حِرز، وتكون مشتركة بين جميع أنواع الملفات.

عندما يختار المستخدم ملفًا من جهازه، تقوم المنصة باستخراج وتسجيل المعلومات التالية:

الوظيفة

الوصف

File Information

اسم الملف وحجمه وامتداده

SHA-256 Hash

حساب بصمة رقمية لمحتوى الملف

Hash Verification

مقارنة البصمة المحسوبة ببصمة مرجعية يدخلها المستخدم

File Signature

قراءة Magic Bytes للتعرف على النوع الحقيقي للملفات المدعومة

File Type Validation

مقارنة نوع الملف المستنتج بامتداده

Evidence Reference

إدخال رقم مرجعي للقضية أو الدليل

Analyst Information

إدخال اسم المحلل اختياريًا

Analysis Timestamp

تسجيل وقت تنفيذ التحليل

مثال:

يرفع المستخدم ملفًا اسمه report.jpg، لكن File Signature تشير إلى أنه ملف PDF.

تظهر النتيجة:

File Type Mismatch

Review

Filename

report.jpg

Extension

JPG

Detected Signature

PDF

Result

Extension mismatch

عدم تطابق الامتداد مع النوع الحقيقي مؤشر يستحق الفحص، وليس دليلًا كافيًا على أن الملف خبيث.

وهذا يرتبط بما تعلمناه في Digital Forensics باستخدام WinHex، لكن هنا نقدم وظيفة مشابهة بشكل آلي داخل موقعنا.

الميزة الثانية: تحليل الصور — Image Metadata Analysis

عند رفع صورة JPG أو TIFF مدعومة، تستخرج المنصة بيانات EXIF المتاحة داخلها.

مثل:

- Camera Model: نوع الكاميرا.
- Date Taken: التاريخ المسجل لالتقاط الصورة.
- GPS Coordinates: الإحداثيات إن كانت موجودة.
- Image Dimensions: أبعاد الصورة.
- Software Information: البرنامج المسجل في بيانات الصورة.

مثال: لو رفع المحلل صورة، قد يجد أن Metadata تشير إلى برنامج تحرير صور أو تاريخ معين.

تعرض المنصة هذه المعلومات، مع توضيح أن Metadata قابلة للتعديل أو الحذف، ولا تكفي وحدها لإثبات التلاعب.

في النسخة الأولى، لا نحتاج إضافة ELA أو كشف التزييف بالذكاء الاصطناعي؛ لأنها تتطلب تحليلًا أكثر تعقيدًا.

الميزة الثالثة: تحليل سجلات الأنظمة — Log Security Analysis

هذه واحدة من أهم المميزات التي تميز تقصّي عن حِرز.

المستخدم يرفع ملف Apache Access Log، وتقوم المنصة بتحليل السجلات بحثًا عن أنماط قد تشير إلى نشاط غير طبيعي.

الفحوصات المقترحة للنسخة الأولى:

Detection Rule

ماذا تكتشف؟

Repeated Login Attempts

عددًا مرتفعًا من طلبات تسجيل الدخول من عنوان IP واحد خلال فترة قصيرة

Sensitive Path Access

طلبات متكررة لمسارات مثل /admin و/.env

High Error Rate

ارتفاعًا في استجابات 401 و403 و404 من مصدر واحد

كل Finding يحتوي على عنوان IP، وعدد الطلبات، والفترة الزمنية، وأرقام الأسطر الداعمة، ومستوى خطورة تقديري.

مثال عملي:

ملف access.log يحتوي على 30 طلبًا إلى /login من عنوان IP واحد خلال 60 ثانية.

تعرض المنصة:

Repeated Login Attempts

Medium

Source IP: 192.0.2.15

Requests: 30 within 60 seconds

Evidence: Lines 120–150

Interpretation

Multiple login attempts were detected from the same IP address within a short period. This may indicate automated login activity.

Recommendation

Review authentication logs, investigate the source, and consider appropriate rate limiting.

مثال افتراضي، وليس نتيجة فحص حقيقية.

مهم أن نوضح أن ارتفاع عدد الطلبات لا يثبت وقوع Brute Force Attack؛ فقد يكون هناك سبب مشروع. لذلك نعرض النتائج بوصفها Suspicious Indicators.

الميزة الرابعة: تحليل أمان الكود — Code Security Analysis

هنا نربط المشروع بمجال Application Security.

المستخدم يرفع ملف Python مثل login.py، وتقوم المنصة بفحص الكود دون تشغيله، باستخدام قواعد تحليل ثابتة محددة.

الفحوصات المقترحة:

Security Check

مثال على ما تبحث عنه

Hardcoded Credentials

كلمات مرور أو مفاتيح مكتوبة داخل الكود

Dangerous Functions

استخدام eval() أو exec() الذي قد يكون خطرًا بحسب مصدر المدخلات

Insecure Hashing

استخدام MD5 أو SHA-1 في سياقات أمنية غير مناسبة

Debug Configuration

إعدادات Debug غير الآمنة عند استخدامها في بيئة إنتاج

Potential SQL Injection

أنماط محددة لبناء SQL Queries باستخدام دمج النصوص، إذا توفر وقت لتطويرها

مثال:

ADMIN_PASSWORD = "admin123"

تكتشف المنصة نمط كلمة مرور مكتوبة داخل الكود، وتعرض:

Potential Hardcoded Password

High

File: login.py — Line 1

ADMIN_PASSWORD = "admin123"

Risk

Credentials stored directly in source code may be exposed if the code is shared or leaked.

Recommendation

Use secure secrets management and avoid embedding credentials in source code.

كيف ننفذ الفحص بدون رفع الكود للسيرفر؟

في النسخة الأولى، نستخدم JavaScript داخل المتصفح لفحص أنماط محددة، ويمكن تطوير التحليل لاحقًا باستخدام Parser أكثر دقة.

لن نعتمد على Semgrep CLI في هذه النسخة؛ لأنه لا يعمل مباشرة كأداة متصفح عادية.

حدود الميزة: هذا فحص أولي وليس SAST Engine شاملًا. قد ينتج False Positives، وقد لا يكتشف بعض الثغرات. ونوضح ذلك داخل التقرير.

الميزة الخامسة: ربط النتائج بضوابط NCA ( مو اكيد بعد نسويها )

NCA Security Control Mapping 

هذه الميزة تعطي المشروع جانبًا محليًا مميزًا في السوق السعودي.

عندما تكتشف المنصة مشكلة في الكود، يمكنها عرض مرجع من ضوابط الهيئة الوطنية للأمن السيبراني ذي صلة بالمشكلة، إذا كان هناك ربط موثق ومراجع.

مثلاً:

Finding: Potential Hardcoded Password

Related Security Area: Secure Coding / Credentials Management

NCA Mapping: مرجع ضابط ذي صلة بعد التحقق من نصه الرسمي ونطاق تطبيقه.

Recommendation: Avoid hardcoded credentials and implement secure secrets management.

Advisory mapping only — not an NCA compliance certification.

كيف ننفذ الربط؟

ننشئ ملف قواعد محليًا، مثل nca_mapping.json، يحتوي على:

- Security Rule ID.
- اسم المشكلة الأمنية.
- وصفها.
- مرجع NCA ذي الصلة.
- إصدار الوثيقة الرسمية.
- سبب الربط.
- التوصية الأمنية.

نبدأ بثلاث قواعد فقط، ونراجع أرقام الضوابط ونصوصها من الوثائق الرسمية قبل تضمينها في المنتج.

مهم جدًا: لا نقول إن النظام يؤكد توافق الكود مع NCA؛ لأن التوافق الكامل يتطلب تقييم ضوابط تنظيمية وتقنية وتشغيلية لا يمكن إثباتها من ملف Python فقط.

بدلًا من عرض نسبة امتثال مضللة، نعرض Security Findings & Related NCA Controls.

الميزة السادسة: تقرير الأدلة والتحليل — Evidence Analysis Report

بعد انتهاء الفحص، يستطيع المستخدم إنشاء تقرير PDF محليًا يحتوي على الأقسام التالية:

القسم

المحتوى

Case Information

الرقم المرجعي واسم المحلل

Evidence Details

اسم الملف وحجمه ونوعه

Integrity Information

SHA-256 ونتيجة التحقق من البصمة إن توفرت

Metadata

البيانات المستخرجة حسب نوع الملف

Security Findings

الملاحظات المكتشفة ومستويات خطورتها

Evidence References

أرقام الأسطر أو مواقع النتائج

NCA References

الضوابط ذات الصلة عند توفر ربط موثق مو اكيد قلت

Recommendations

التوصيات الأمنية

Analysis Limitations

حدود الفحص والأمور التي لم يتم التحقق منها

التقرير لا يثبت وقوع اختراق أو صحة الدليل قانونيًا، بل يوثّق الفحص والنتائج التي تم التوصل إليها.

5\. كيف تكون واجهة المستخدم؟

أقترح واجهة عربية RTL بتصميم بسيط، مشابه في سهولة الاستخدام لفكرة حِرز، لكن بهوية بصرية خاصة بنا.

بدل خمس أو ست صفحات، نستخدم ثلاث شاشات رئيسية فقط:

الشاشة الأولى: Evidence Intake

اسم المشروع، وصف مختصر، منطقة رفع الملف، رقم القضية، اسم المحلل، وزر بدء الفحص.

الشاشة الثانية: Analysis Results

معلومات الدليل، SHA-256، Metadata، نتائج الفحص، تفاصيل كل Finding، والتوصيات. يظهر التحليل المناسب بحسب نوع الملف.

الشاشة الثالثة: Report Preview

معاينة التقرير قبل تنزيله، مع إمكانية إضافة ملاحظات المحلل وتصديره بصيغة PDF.

6\. التقنيات المقترحة — Technology Stack

الجزء

التقنية

Frontend

React + TypeScript + Vite

UI Design

Tailwind CSS

File Reading

Browser File API

SHA-256

Web Crypto API

File Signature

JavaScript Binary Parsing

Image Metadata

exifr

Log Analysis

TypeScript + Regex + Log Parser

Code Analysis

JavaScript/TypeScript Rules، مع Parser اختياري

NCA Mapping

Local JSON Rules

PDF Reports

jsPDF أو pdf-lib

Hosting

GitHub Pages أو Cloudflare Pages

Version Control

GitHub

ما نحتاج Backend أو Database في النسخة الأولى.

جميع عمليات تحليل الأدلة تتم داخل المتصفح. ويمكن حفظ بيانات الجلسة مؤقتًا في الذاكرة فقط، دون تخزين دائم للملفات.

ولضمان الخصوصية فعلًا، نحتاج مراجعة طلبات الشبكة والتبعيات المستخدمة، وعدم تضمين خدمات خارجية ترسل محتوى الملفات أو نتائجها.

7\. نطاق المشروع خلال أسبوع — MVP Scope

نطاق النسخة الأولى

MVP

قائمة تنفيذ قابلة للتتبع

0/8

رفع الملفات وقراءة محتواها محليًا

حساب SHA-256 والتحقق منه

فحص File Signature للأنواع المدعومة

استخراج EXIF للصور

تحليل Apache Logs بثلاث قواعد

فحص Python Code بثلاث قواعد

ربط النتائج بمراجع NCA مختارة ومراجعة

تصدير تقرير PDF موحد

ونؤجل للإصدارات المستقبلية: إدارة القضايا المتعددة، Chain of Custody متكاملة، ELA، تحليل البرمجيات الخبيثة، فحص الشبكات، التكامل مع Semgrep Server، وAI Analysis.

8\. توزيع العمل على شخصين

اليوم

العضوة الأولى: Forensics & Documentation

العضوة الثانية: Security Analysis

1

إعداد المشروع وتصميم واجهة رفع الملفات

تحديد قواعد Log وCode Analysis وتجهيز ملفات الاختبار

2

SHA-256 وHash Verification

Apache Log Parser

3

File Signature وFile Type Detection

قواعد اكتشاف الأنشطة المشبوهة

4

EXIF Metadata

Code Analysis Rules

5

PDF Report وEvidence Details

NCA Mapping ومخرجات Findings

6

دمج الواجهة وتحسين تجربة الاستخدام

دمج التحليلات واختبارها

7

اختبار شامل وتجهيز العرض

تجهيز Demo وحالات الاختبار

هذه خطة طموحة لأسبوع واحد، لذلك الأفضل جعل NCA Mapping وCode Analysis محدودتين جدًا، وعدم التوسع قبل اكتمال توثيق الأدلة وتحليل الـLogs والتقرير.













































أشوف أفضل شيء نسويه في تقصّي هو إننا نستفيد من أكثر شيء نجح في تجربة حِرز: المستخدم يدخل، يفهم الفكرة خلال ثوانٍ، ويقدر يجرب المنتج فورًا بدون تسجيل أو إعدادات.

وبالنسبة للديمو، عندي اقتراح أحسه مناسب جدًا لمشروعكم: بدل ثلاثة سيناريوهات منفصلة، نسوي تجربة واحدة اسمها «جرّب تقصّي»، ومنها نعرض رحلة كاملة من استلام الدليل إلى التقرير.

1. كيف أتخيل واجهة تقصّي؟

أرشح تصميم عربي RTL، داكن وأنيق، بألوان كحلي فحمي وأخضر فيروزي، وبدون Dashboard مليان أرقام ورسومات ما نحتاجها.

تقصّي

عن المنصة

الخصوصية

Digital Evidence Analysis

من الدليل إلى المعلومة الأمنية

وثّق أدلتك الرقمية، حلّل المؤشرات الأمنية، وصدّر تقريرك — كل ذلك داخل متصفحك.

ابدأ تحليل دليل

Local Processing

اسحب الملف هنا أو اختر من جهازك

Images · Apache Logs · Python

جرّب تقصّي

اكتشف كيف تعمل المنصة باستخدام دليل تجريبي جاهز.

بدون تسجيل حساب · بدون رفع الملفات للسيرفر

تصور أولي للواجهة الرئيسية

أهم شيء عندي إن الصفحة الرئيسية ما تعرض للمستخدم كل التفاصيل التقنية دفعة واحدة. نخليه يبدأ أولًا، وبعدها تظهر المعلومات تدريجيًا.

2\. فكرة الديمو اللي أرشحها: «قضية تجريبية واحدة»

بدل ما تقولون للجنة: «الحين بنجرب صورة، بعدين Log، بعدين Code»، نخلي عندنا ملف قضية تجريبية واحد يحتوي على ثلاثة أدلة مترابطة.

مثلاً قصة بسيطة:

تم رصد نشاط غير معتاد على تطبيق ويب، ووصل للمحلل ملف سجل الدخول ونسخة من كود تسجيل الدخول وصورة مرتبطة بالقضية. كيف نوثق الأدلة ونفحصها في مكان واحد؟

نسميها:

Case #DEMO-001 — Suspicious Web Activity

جرّب تقصّي

قضية تدريبية ببيانات اصطناعية

Demo Case

DEMO-001

Suspicious Web Activity

access.log

Web activity evidence

Suspicious

login.py

Application source evidence

Review

screenshot.jpg

Image metadata evidence

Metadata

الأدلة الثلاثة مرتبطة بالقضية التجريبية نفسها، وليس بالضرورة أن يكون بينها ارتباط جنائي مثبت.

الميزة هنا إنكم تشرحون قصة واحدة، مو ثلاث قصص مختلفة. لكن تقنيًا هذا يتطلب أن المنصة تدعم أكثر من ملف في جلسة واحدة، وهي إضافة بسيطة نسبيًا لإدارة النتائج، لكنها توسع نطاق النسخة الأولى.

3\. كيف تكون رحلة المستخدم؟

أقترح أربع خطوات فقط:

1

استلام

2

توثيق

3

تحليل

4

تقرير

نتائج تحليل القضية

Completed

Evidence

3

Findings

2

Documented

3

Repeated Login Attempts

Medium

access.log — Lines 120–150

Potential Hardcoded Password

High

login.py — Line 12

Export Case Report (PDF)

نتائج افتراضية لتوضيح شكل العرض.

4\. كيف تعرضونه أمام اللجنة في دقيقتين؟

أشوف أفضل عرض يكون كذا:

1. أول 20 ثانية — المشكلة
2. تقولون إن المحلل قد يحتاج أكثر من أداة لتوثيق الدليل وفحصه، وإن تقصّي يجمع هذه الخطوات في مكان واحد.
3. 30 ثانية — بدء التجربة
4. تضغطون «جرّب تقصّي»، فتظهر القضية التجريبية وملفاتها الثلاثة. ما يحتاج تفتحون File Explorer أو تبحثون عن ملفات.
5. 40 ثانية — التوثيق والتحليل
6. تعرضون SHA-256 لأحد الملفات، ثم تفتحون نتيجتين أمنيتين: واحدة من الـLog وواحدة من الكود، مع رقم السطر والتوصية.
7. 30 ثانية — التقرير والخصوصية
8. تعرضون معاينة التقرير الموحد وتنزلونه PDF، ثم توضحون أن الملفات عولجت داخل المتصفح.

بهذا أنتم وريتم قيمة المشروع كاملة بدون ما تعيدون عملية الرفع والتحليل ثلاث مرات.

5\. كيف ننفذ «جرّب تقصّي» بدون ما نخرب خصوصية المشروع؟

أفضل طريقة هي أن ملفات الديمو تكون ملفات اصطناعية ثابتة ومضمنة مع الموقع، ويقرأها نفس محرك التحليل المستخدم للملفات الحقيقية.

يعني زر «جرّب تقصّي» ما يعرض نتائج محفوظة مسبقًا فقط، بل يشغّل التحليل فعلًا على ملفات التجربة.

وهذا فرق مهم جدًا في مصداقية الديمو.

ولأننا نتكلم عن أسبوع واحد، عندنا خياران:



تجربة ملف واحد

تجربة قضية بثلاثة ملفات

سهولة التنفيذ

أسهل

متوسطة

عرض كل المميزات

يحتاج تبديل الملفات

يعرضها في رحلة واحدة

PDF

تقرير لكل ملف

تقرير موحد للقضية

مناسبة لأسبوع

ممتازة

ممكنة مع ضبط النطاق

أنا أميل لتجربة القضية الواحدة لأنها تعطي إحساسًا بمنتج حقيقي، لكن بشرط نخلي إدارة القضية بسيطة جدًا: رقم مرجعي، قائمة ملفات، نتائج، وتقرير. بدون حسابات أو قاعدة بيانات أو Chain of Custody متقدمة.

6\. تفاصيل صغيرة بتفرق جدًا في جودة الواجهة

أبي الواجهة تكون فيها هذه اللمسات:

- Progress Stepper: يوضح للمستخدم هل هو في مرحلة التوثيق أو التحليل أو التقرير.
- Expandable Findings: النتيجة تظهر مختصرة، والضغط عليها يعرض السبب والسطر والتوصية.
- Copy Hash: نسخ SHA-256 بضغطة واحدة.
- Local Processing Indicator: توضيح أن التحليل يتم محليًا، بعد اختبار ذلك فعليًا.
- Empty States: رسائل جميلة مثل «لم يتم العثور على مؤشرات ضمن الفحوصات المتاحة» بدل شاشة فارغة.
- Sample Data Button: زر تجربة فورية دون الحاجة إلى ملف من المستخدم.

وأبعد تمامًا عن الرسومات البيانية الكثيرة، والـDashboard المزدحم، والصفحات التي تتطلب تسجيل دخول.

اقتراحي النهائي لتجربة تقصّي

الصفحة الرئيسية: عنوان قوي، شرح مختصر، رفع ملف، وزر «جرّب تقصّي».

صفحة النتائج: معلومات الدليل، البصمة الرقمية، ونتائج التحليل، مع إمكانية التنقل بين الأدلة الثلاثة في التجربة.

صفحة التقرير: معاينة موحدة وتصدير PDF.

وأهم شيء: الديمو يكون جزءًا من المنتج نفسه، مو شيء منفصل نسويه فقط للعرض. أي شخص يدخل الموقع بعد المعرض يقدر يضغط «جرّب تقصّي» ويشوف القيمة خلال دقيقة.

وهذا بالضبط نوع التجربة البسيطة اللي يخلي مشروع صغير يظهر بشكل ناضج ومتكامل.



10\. القيمة المضافة — What Makes TAQASSI Different?

مشروعنا يتميز بخمس نقاط:

- Documentation + Analysis: يجمع توثيق الأدلة وتحليلها بدل الاكتفاء بإحدى الوظيفتين.
- Privacy by Design: لا تحتاج الملفات إلى مغادرة متصفح المستخدم أثناء الفحص.
- Multiple Evidence Types: يدعم الصور وسجلات الويب وملفات Python ضمن نطاق محدد.
- Saudi Cybersecurity Context: يربط بعض النتائج بمراجع NCA موثقة دون الادعاء بإثبات الامتثال الكامل.
- Arabic-First Experience: واجهة عربية واضحة مع مصطلحات أمنية إنجليزية، وتقرير احترافي قابل للتصدير.

11\. وصف جاهز لتقديم المشروع

تقصّي | TAQASSI

Digital Evidence Documentation & Security Analysis Platform

تقصّي منصة ويب عربية تهدف إلى تسهيل توثيق الأدلة الرقمية وتحليلها أمنيًا من خلال واجهة موحدة وسهلة الاستخدام، مع الحفاظ على خصوصية الملفات عبر معالجتها محليًا داخل متصفح المستخدم دون الحاجة إلى رفعها إلى خوادم خارجية.

تتيح المنصة للمستخدم توثيق الأدلة الرقمية من خلال حساب البصمات الرقمية (SHA-256)، والتحقق من سلامة الملفات ومطابقة أنواعها الحقيقية مع امتداداتها، بالإضافة إلى استخراج بياناتها الوصفية (Metadata).

كما توفر المنصة إمكانيات لتحليل سجلات تطبيقات الويب (Log Analysis) واكتشاف الأنشطة المشبوهة والمؤشرات الأمنية المحتملة، إلى جانب إجراء فحص أمني أولي للكود المصدري (Code Security Analysis) للكشف عن بعض الممارسات البرمجية غير الآمنة، مع توضيح مواقع المشكلات ومستويات خطورتها وتقديم التوصيات المناسبة لمعالجتها.

وفي نهاية عملية الفحص، يمكن للمستخدم إنشاء تقرير PDF موحد يتضمن معلومات الأدلة الرقمية، والبصمات الرقمية، ونتائج التحليل، والملاحظات الأمنية والتوصيات، بما يسهل مراجعة النتائج وتوثيقها والرجوع إليها لاحقًا.

يسعى المشروع إلى تقديم أداة عملية تجمع بين مبادئ التحقيق الجنائي الرقمي (Digital Forensics)، وأمن التطبيقات (Application Security)، والتحليل الأمني (Security Analysis)، مع التركيز على سهولة الاستخدام، وحماية خصوصية البيانات، وتبسيط عملية توثيق الأدلة وتحليلها في منصة واحدة.











































































يلا نرتب واجهات تقصّي | TAQASSI من البداية بشكل واضح، بحيث يكون عندنا موقع أنيق بفايب حِرز، وتجربة سهلة للزائر، وفي نفس الوقت ما نعقّد البرمجة علينا خلال الأسبوع.

أقترح نعتمد 4 صفحات رئيسية فقط، ونخلي كل صفحة لها هدف واحد.

أولًا: خريطة الموقع (Sitemap)

01 — Landing Page

التعريف بتقصّي + زر بدء التحليل

02 — Evidence Intake

اختيار الملف + بيانات الدليل

03 — Analysis Results

توثيق الدليل + نتائج التحليل الأمني

04 — Report Preview

مراجعة التقرير + تنزيل PDF

المسار يكون:

/ → /analyze → /results → /report

ونضيف زر «جرّب تقصّي» في الصفحة الرئيسية يفتح مثالًا جاهزًا داخل نفس مسار التحليل.

1. Landing Page — الصفحة التعريفية

هذه أهم صفحة من ناحية الانطباع الأول، لأنها اللي بيشوفها الزائر بعد مسح الـQR Code.

تقصّي

المميزات · كيف يعمل

DIGITAL EVIDENCE & SECURITY ANALYSIS

كل دليل يحمل تفاصيل تستحق التقصّي

وثّق أدلتك الرقمية، اكتشف المؤشرات الأمنية، واحصل على تقرير واضح — في منصة واحدة.

ابدأ التحليل

جرّب تقصّي باستخدام مثال جاهز

توثيق الأدلة

التحليل الأمني

تقارير PDF

أقسام الصفحة من فوق لتحت:

1. Navbar: الشعار، المميزات، كيف يعمل، زر ابدأ.
2. Hero: عنوان قوي، وصف قصير، زران: «ابدأ التحليل» و«جرّب مثالًا».
3. Features: توثيق الأدلة، تحليل الصور، تحليل السجلات، تحليل الكود، التقارير.
4. How It Works: ارفع → وثّق وحلّل → راجع التقرير.
5. Privacy: توضيح أن الملفات تُعالج داخل المتصفح.
6. Footer: اسم المشروع والفريق.

ما نحتاج صفحة مستقلة لكل ميزة.

2\. Evidence Intake — رفع الدليل

هنا يبدأ الاستخدام الحقيقي. نخلي الواجهة بسيطة جدًا، وما نطلب بيانات كثيرة.

تقصّي

الخطوة 1 من 3

إضافة دليل رقمي

اختر الملف الذي تريد توثيقه وتحليله.

اسحب الملف أو اختره من جهازك

JPG, PNG, PDF, LOG, PY

الرقم المرجعي (اختياري)

اسم المحلل (اختياري)

بصمة SHA-256 مرجعية (اختياري)

اتركها فارغة إذا لم تكن لديك بصمة سابقة.

بدء التحليلالزر هنا للعرض التخطيطي فقط.

قرار مهم: ما نخلي المستخدم يختار يدويًا نوع التحليل. المنصة تتعرف على الملف وتعرض التحليل المناسب له.

3\. Analysis Results — نتائج التحليل

هذه أهم صفحة وظيفيًا، وأقترح نقسمها إلى قسمين واضحين بدل Tabs كثيرة.

نتائج تحليل الدليل

access.log · DEMO-001

اكتمل الفحص

توثيق الدليل — Evidence Documentation

اسم الملف

access.log

نوع الملف

Apache Log

SHA-256

e3b0c442...b855

Security Findings

2 Findings

Repeated Login Attempts

Medium

192.0.2.15 · 30 requests / 60 seconds

تم رصد محاولات متكررة للوصول إلى مسار تسجيل الدخول من نفس المصدر.

عرض التفاصيل والتوصية

Sensitive Path Access

Medium

/admin · /.env

طلبات لمسارات قد تحتوي على موارد حساسة.

عرض التفاصيل والتوصية

متابعة إلى التقريربيانات تجريبية لتوضيح التصميم.

وبحسب الملف، تتغير الأقسام تلقائيًا:

نوع الملف

ما يظهر بعد التوثيق

Image

EXIF Metadata، الأبعاد، نوع الملف

Apache Log

Suspicious Activity Findings

Python

Code Security Findings

PDF أو ملف آخر مدعوم

Hash وFile Signature ومعلومات الدليل

ما نعرض Security Findings فارغة للصور إذا ما عندنا فحص أمني مناسب لها. نعرض فقط المعلومات ذات الصلة.

4\. Report Preview — التقرير

هنا نخلي التجربة تنتهي بشيء ملموس يقدر الزائر ينزله.

تقرير تحليل الدليل

راجع المعلومات قبل التصدير

تقصّي | TAQASSI

Evidence Analysis Report

Evidence Information

Case: DEMO-001

File: access.log

SHA-256: e3b0c442...

Analysis Summary

2 suspicious indicators detected.

Recommendations and evidence references included.

Generated locally by TAQASSI

ملاحظات المحلل (اختياري)

تنزيل التقرير PDFمعاينة تصميمية وليست تقريرًا مولّدًا فعليًا.

5\. وين نحط «جرّب تقصّي»؟

أنا أرشح نحطه في مكانين فقط: في الـLanding Page كزر واضح، وفي صفحة رفع الدليل كخيار بديل للرفع.

وعشان ما نوسع النطاق، نخلي التجربة الجاهزة في النسخة الأولى ملف Apache Log واحد يحتوي على أنشطة مشبوهة، وتشتغل عليه عملية التحليل الحقيقية. هذا يكفي لعرض الرحلة كاملة: توثيق → تحليل → تقرير.

أما تجربة قضية كاملة بثلاثة أدلة، نخليها تطويرًا إضافيًا إذا خلصتم الأساسيات مبكرًا.

6\. توزيع الصفحات على أيام التنفيذ

اليوم

الواجهة

1

Landing Page + Navbar + Design System

2

Evidence Intake

3–4

Analysis Results

5

Report Preview

6

Responsive Design + ربط الصفحات

7

QR Code + تجربة الزوار + الاختبار النهائي

قرارات التصميم اللي أقترح نعتمدها

قائمة اعتماد تصميم تقصّي

واجهة عربية RTL

المصطلحات التقنية بالإنجليزية عند الحاجة

Dark Theme

كحلي فحمي + فيروزي + بطاقات هادئة

بدون Login

دخول مباشر للتجربة

أربع صفحات فقط

Landing، Intake، Results، Report

Demo جاهز

ملف اصطناعي يمر بمحرك التحليل الحقيقي

QR Code

يوصل للصفحة التعريفية من البوستر والطاولة

اعتماد القرارات والبدء بالتصميم



























































































تمام! بنضغط خطة تقصّي | TAQASSI إلى 4 أيام فقط، لكن بطريقة ذكية: نشتغل بالتوازي، وكل وحدة تكون مسؤولة عن Features محددة، ونخصص وقتًا واضحًا للمهام اللي تحتاج تعاون.

هدفي أنكم بنهاية اليوم الثالث يكون عندكم مشروع شغال بالكامل، واليوم الرابع للاختبارات والنشر وتجهيز المعرض.

ولأن الوقت صار أقصر، بنعتمد نسخة MVP: قضية واحدة تحتوي حتى 3 ملفات، تحليل محلي، نتائج موحدة، وتقرير PDF. بدون Backend أو Database أو Login.

خطة تنفيذ تقصّي — 4 أيام

4

أيام

2

مطورتان

3

ملفات ديمو

الوقت المقترح: 7–9 ساعات يوميًا لكل وحدة، مع 1–2 ساعة تعاون يوميًا.

المشروع مبدئيًا جاهز على GitHub، لذلك ما راح نعيد إنشاء React أو إعداد المستودع من الصفر.

1. تقسيم المسؤوليات النهائي

أنتِ — Frontend & Forensics

صاحبتك — Security Analysis

Landing Page وNavigation

Apache Log Parser

Upload وCase Form

Log Detection Rules

SHA-256 وHash Verification

Python Code Scanner

Magic Bytes للأنواع المدعومة

Security Findings

EXIF للصور المدعومة

ملفات الديمو الاصطناعية

Results Page وPDF

اختبار المحركات الأمنية

مشترك: Shared Types، analyzeCase()، ربط النتائج، اختبار الديمو، Cloudflare Deployment.

2\. الـFeatures ومواعيد تسليمها

Feature

المسؤولة

موعد الانتهاء

F01 — Architecture & Shared Types

مشتركة

اليوم 1 صباحًا

F02 — Landing & Navigation

أنتِ

اليوم 2

F03 — Evidence Intake & Forensics

أنتِ

اليوم 2

F04 — Apache Log Analyzer

صاحبتك

اليوم 2

F05 — Python Scanner

صاحبتك

اليوم 2

F06 — Case Results & Integration

مشتركة

اليوم 3

F07 — PDF Report

أنتِ

اليوم 3

F08 — Demo, QA & Deployment

مشتركة

اليوم 4

اليوم الأول — تأسيس المشروع وبناء المحركات الأساسية

Foundation + Core Development

الهدف: كل وحدة تبدأ Feature مستقلًا، ونتفق على البيانات قبل ما نبرمج.

مع بعض — أول ساعة ونصف

- صاحبتك تقبل دعوة GitHub وتشغل المشروع عندها.
- تثبيت React Router وTailwind CSS ومكتبة اختبار عند الحاجة.
- تجهيز هيكلة المجلدات.
- إنشاء src/types/analysis.ts وتعريف Evidence وFinding وCaseResult.
- الاتفاق على الدوال التي ستوفرها محركات التحليل.
- إنشاء Branch مستقل لكل وحدة.

أنتِ — F02 + بداية F03

- إعداد التصميم العام وRTL.
- بناء Navbar والصفحات الأساسية.
- بناء واجهة رفع الملفات.
- عرض اسم الملف وحجمه وامتداده.
- حساب SHA-256 باستخدام Web Crypto.
- إضافة Hash Verification إذا توفر وقت.

صاحبتك — بداية F04 + F05

- بناء Apache Log Parser.
- استخراج IP وTimestamp وPath وStatus Code.
- كتابة قواعد كشف أولية.
- إنشاء دالة Python Scanner تقرأ الكود كنص.
- إعداد ملفات اختبار صغيرة.

تسليم اليوم الأول

واجهة رفع ملفات تعمل، SHA-256 يعمل، ونسخة أولية من Log Parser وPython Scanner جاهزة.

اليوم الثاني — إكمال الـFeatures واختبارها

Feature Completion

الهدف: نخلص وظائف التحليل قبل ما نبدأ الربط النهائي.

أنتِ — إكمال F02 وF03

- إكمال Landing Page.
- إضافة Magic Bytes للأنواع المدعومة.
- استخراج EXIF من صور JPEG المدعومة.
- عرض Evidence Cards.
- إظهار الأخطاء والملفات غير المدعومة.
- تجربة رفع صورة وLog وPython.

صاحبتك — إكمال F04 وF05

- كشف محاولات الدخول المتكررة.
- كشف المسارات الحساسة مثل /.env.
- كشف كثرة HTTP Errors.
- كشف Hardcoded Credentials المحتملة.
- كشف eval() وexec().
- كشف استخدام MD5/SHA-1 في سياقات محتملة.
- إرجاع Findings مع Severity وLine وRecommendation.
- تجهيز ملفات الديمو الثلاثة.

مع بعض — آخر ساعة

- اختبار نتائج كل محرك بشكل مستقل.
- مراجعة شكل الـFindings.
- دمج الـBranches الجاهزة في main.
- الاتفاق على سيناريو DEMO-001.

تسليم اليوم الثاني

كل المحركات تعمل بشكل مستقل، والـLanding Page وUpload جاهزتان.

اليوم الثالث — Integration + PDF + Demo

اليوم الأهم — عمل مشترك

الهدف: ربط كل شيء في تجربة واحدة من البداية للنهاية.

أنتِ — F06 + F07

- بناء صفحة Results.
- عرض الأدلة والـHashes.
- عرض Findings حسب الملف ومستوى الخطورة.
- بناء قالب تقرير PDF عربي.
- ربط زر تنزيل التقرير بنتائج القضية.

صاحبتك — F06 + F08

- بناء analyzeCase() لتشغيل المحركات المناسبة.
- تجميع نتائج الملفات الثلاثة.
- ربط كل Finding بالملف الصحيح.
- اختبار سيناريو DEMO-001.
- تجهيز النتائج المتوقعة لكل ملف.

مع بعض — جلسة Integration

- ربط Upload بمحرك analyzeCase().
- ربط analyzeCase() بصفحة Results.
- تنفيذ زر «جرّب تقصّي».
- التأكد أن الديمو يشغّل التحليل الحقيقي.
- اختبار تقرير PDF على نتائج الديمو.
- تشغيل npm run build ومعالجة الأخطاء.

تسليم اليوم الثالث

موقع يعمل بالكامل: رفع الملفات ← تحليل ← نتائج ← تقرير PDF، مع ديمو حقيقي.

اليوم الرابع — Testing + Deployment + Exhibition

Final QA & Launch

الهدف: إصلاح المشاكل ونشر نسخة مستقرة للعرض.

أنتِ

صاحبتك

مع بعض

تحسين التصميم وRTL

اختبار Log Rules

End-to-End Testing

اختبار الجوال

اختبار Python Scanner

إصلاح Bugs

مراجعة PDF العربي

اختبار False Positives

مراجعة GitHub

تجهيز QR Code

اختبار ملفات الديمو

Cloudflare Pages

تجهيز شرح الواجهة

تجهيز شرح التحليل

تجربة العرض النهائي

الاختبارات الأساسية:

- رفع ملف صورة وعرض SHA-256.
- رفع Log وإظهار نشاط مشبوه.
- رفع Python وإظهار نتائج أمنية.
- تشغيل «جرّب تقصّي» وتحليل الملفات الثلاثة.
- تنزيل تقرير PDF عربي قابل للقراءة.
- التأكد أن محتوى ملفات المستخدم لا يُرسل إلى خادم.
- تجربة الموقع من الجوال باستخدام الرابط المنشور.

تسليم اليوم الرابع: رابط Cloudflare يعمل، QR Code جاهز، والنسخة النهائية مستقرة.

3\. متى لازم تشتغلون مع بعض؟

الوقت

المهمة المشتركة

ليش؟

يوم 1 — البداية

Architecture وTypes

عشان تتفقون على المدخلات والمخرجات

يوم 2 — النهاية

مراجعة المحركات

عشان ما تظهر مشاكل ربط لاحقًا

يوم 3 — أغلب اليوم

Integration وDemo

لأن أجزاء المشروع تعتمد على بعضها

يوم 4 — النهاية

QA والنشر

للتأكد من جاهزية العرض

أصعب مهمتين: analyzeCase() وربط المحركات، ثم إنشاء PDF عربي. إذا تعطلتم في واحدة منها، اشتغلوا عليها سوا بدل ما تظل وحدة تحاول لحالها.

4\. خطة بديلة إذا تأخرنا

بما أن المدة قصيرة جدًا، هذه أولوياتنا:

الأولوية

الميزات

P0 — لازم تشتغل

Upload، SHA-256، Apache Log Analysis، Python Scanner، Results، Demo، PDF

P1 — مهمة

Landing Page جيدة، Hash Verification، Magic Bytes، EXIF

P2 — يمكن تبسيطها

دعم صيغ إضافية، تصميم متقدم، فلاتر النتائج، إدارة قضايا متعددة

لو واجهتكم مشكلة كبيرة في PDF العربي، نستخدم صفحة تقرير HTML منسقة للطباعة والحفظ كـPDF من المتصفح، بدل ما نضيع وقت المشروع.

ولو تأخرت ميزة EXIF أو Magic Bytes، لا توقفون Integration عشانها.

5\. متابعة تنفيذ الأيام الأربعة

Progress Tracker

0/20 مهمة

يوم 1يوم 2يوم 3يوم 4

اليوم 1 — Foundation

GitHub والتعاون

Shared Types وArchitecture

Upload + SHA-256

Log Parser أولي

Python Scanner أولي

القرار النهائي: بنهاية اليوم الثاني نوقف إضافة Features جديدة، واليوم الثالث للربط والتقرير والديمو، واليوم الرابع للاختبار والنشر فقط. بهذا التقسيم تقدرون تطلعون بنسخة قوية ومقنعة للعرض خلال أربعة أيام، بشرط الالتزام بالنطاق وعدم توسيعه أثناء التنفيذ.

تقصّي — خطة التنفيذ (4 أيام)

Nov 16, 2026 · @LONA

الهدف والنطاق

بنهاية اليوم الثالث يكون الموقع شغال بالكامل، واليوم الرابع للاختبار والتثبيت وتجهيز المعرض فقط. نشتغل بالتوازي، كل وحدة مسؤولة عن Features محددة، والمهام المشتركة لها أوقات ثابتة.

- النسخة: MVP — قضية واحدة حتى 3 ملفات، تحليل محلي داخل المتصفح، نتائج موحدة، وتقرير PDF. بدون Backend أو Database أو Login.
- الرحلة: رفع ← توثيق ← تحليل ← نتائج ← تقرير PDF، مع زر «جرّب تقصّي» اللي يشغّل التحليل الحقيقي على قضية DEMO-001.
- الوقت: 7–9 ساعات يوميًا لكل وحدة، منها 1–2 ساعة تعاون.
- البداية: المشروع جاهز مبدئيًا على GitHub، فما نعيد إنشاء React أو الريبو.
- النشر: GitHub Pages من اليوم الأول، مو اليوم الأخير.
- تجميد الميزات: نهاية اليوم الثاني. بعدها ربط وتقرير واختبار بس، ولا Feature جديدة.

الأولويات

الأولوية

الميزات

القرار

P0 — لازم تشتغل

Upload، SHA-256، Apache Log Analysis، Python Scanner، Results، «جرّب تقصّي»، PDF، النشر

لا تُحذف

P1 — مهمة

Landing Page، Hash Verification، Magic Bytes، EXIF

تتبسّط أو تتأجل بدون ما توقف الربط

P2 — تبسيط

صيغ إضافية، تصميم متقدم، فلاتر النتائج، قضايا متعددة

بعد المعرض

خارج النطاق

NCA Mapping، ELA، AI، Chain of Custody متكاملة

نذكرها كتطوير مستقبلي في العرض

تقسيم المسؤوليات

لونا — Frontend & Forensics

العضوة الثانية — Security Analysis

Landing Page وNavigation

Apache Log Parser

Upload وCase Form

Log Detection Rules (3 قواعد)

SHA-256 وHash Verification

Python Code Scanner (3 قواعد)

Magic Bytes للأنواع المدعومة

analyzeCase() وتجميع الـFindings

EXIF للصور

ملفات الديمو الاصطناعية ونتائجها المتوقعة

Results Page وتقرير PDF

اختبارات المحركات (Vitest)

—

النشر على GitHub Pages وCSP

مشترك: Shared Types، الربط النهائي، زر «جرّب تقصّي»، اختبار End-to-End، وتجهيز العرض. كل وحدة تشتغل على فرعها (feat/forensics-ui وfeat/analysis)، والدمج في main بـPull Request آخر كل يوم.

الـFeatures ومواعيدها

Feature

المسؤولة

ينتهي

F01 — Architecture & Shared Types + analyzeCase() stub

مشترك

اليوم 1 (الصباح)

F02 — Deployment Pipeline (GitHub Pages + CSP)

الثانية

اليوم 1

F03 — Landing & Navigation

لونا

اليوم 2

F04 — Evidence Intake & Forensics (Hash، Magic Bytes، EXIF)

لونا

اليوم 2

F05 — Apache Log Analyzer

الثانية

اليوم 2

F06 — Python Scanner

الثانية

اليوم 2

F07 — Case Results & Integration

مشترك

اليوم 3

F08 — PDF Report

لونا

اليوم 3

F09 — Demo Case «جرّب تقصّي»

مشترك

اليوم 3

F10 — QA & Exhibition

مشترك

اليوم 4

البنية التقنية

التقنيات: React + TypeScript + Vite، Tailwind CSS، React Router (HashRouter)، Web Crypto API، exifr، Vitest. النشر على GitHub Pages.

الصفحات

المسار

الصفحة

المحتوى

\#/

Landing

العنوان، الوصف، «ابدأ تحليل دليل»، «جرّب تقصّي»

\#/intake

Evidence Intake

رفع حتى 3 ملفات، رقم القضية، اسم المحلل، البصمة المرجعية (اختياري)

\#/results

Case Results

بطاقات الأدلة، الـHashes، Metadata، الـFindings مرتبة حسب الخطورة

\#/report

Report Preview

معاينة التقرير، ملاحظات المحلل، تنزيل PDF

HashRouter بدل BrowserRouter لأن GitHub Pages يطلّع 404 عند Refresh مع الثاني. بيانات القضية في React Context بالذاكرة فقط، بدون localStorage.

هيكل الملفات

taqassi/

├── .github/workflows/deploy.yml

├── public/

│ ├── demo/ # access.log, login.py, screenshot.jpg

│ └── fonts/ # خط عربي محلي

├── src/

│ ├── components/ # Navbar, FileUploader, EvidenceCard, FindingCard

│ ├── pages/ # Landing, Intake, Results, Report

│ ├── context/CaseContext.tsx

│ ├── services/

│ │ ├── forensics/ # hashing.ts, fileSignature.ts, imageMetadata.ts (لونا)

│ │ ├── analysis/ # logParser.ts, logRules.ts, codeRules.ts (الثانية)

│ │ ├── analyzeCase.ts # يشغّل المحرك المناسب لكل ملف (الثانية)

│ │ └── reporting/ # report.ts (لونا)

│ ├── types/analysis.ts # العقد المشترك — ما يتعدل إلا باتفاق

│ └── App.tsx

├── tests/

└── index.html # lang="ar" dir="rtl" + CSP meta

الأنواع المشتركة وعقد analyzeCase()

أول ساعة نكتب هذا الملف، ونرفع analyzeCase() كـstub يرجّع بيانات وهمية. كذا لونا تبني صفحة Results من اليوم الثاني بدون ما تنتظر المحركات، ويوم الربط نبدّل الـstub بالحقيقي بس.

// src/types/analysis.ts

export type Severity = 'low' | 'medium' | 'high';

export type EvidenceKind = 'image' | 'log' | 'python' | 'other';



export interface Finding {

id: string;

ruleId: string; // LOG-001 … CODE-003

evidenceId: string; // يربط الـFinding بالملف الصحيح

title: string;

severity: Severity;

interpretation: string;

evidence: { lineNumbers?: number[]; snippet?: string; sourceIp?: string; count?: number; timeframe?: string };

recommendation: string;

}



export interface Evidence {

id: string;

file: File;

filename: string;

size: number;

extension: string;

kind: EvidenceKind;

sha256: string;

expectedHash?: string;

hashVerification?: 'match' | 'mismatch';

detectedType: string | null; // من Magic Bytes

extensionMatch: boolean | null;

metadata?: Record\<string, unknown>;

analyzedAt: string; // ISO

error?: string; // ملف تالف أو غير مدعوم

}



export interface CaseResult {

caseReference: string;

analystName?: string;

analystNotes?: string;

evidence: Evidence[];

findings: Finding[];

limitations: string[];

}



// src/services/analyzeCase.ts

export async function analyzeCase(

input: { caseReference: string; analystName?: string; files: File[]; expectedHashes?: Record\<string, string> }

): Promise\<CaseResult>;

كل محرك دالة نقية تستقبل نص وترجّع Findings: analyzeLog(text, evidenceId) وscanPython(text, evidenceId). هذا يخليها سهلة الاختبار بـVitest بمعزل عن الواجهة.

بيئة العمل والنشر: VS Code + GitHub

الكود على GitHub، والنشر تلقائي على GitHub Pages مع كل دمج في main. ما فيه سيرفر ولا SSH، وHTTPS جاهز (وهو شرط عشان SHA-256 يشتغل).

الأدوات على جهاز كل وحدة

- Node.js LTS، Git، VS Code، Chrome أو Edge
- إضافات VS Code: ESLint، Prettier، Tailwind CSS IntelliSense، Hex Editor
- أدوات تحقق: exiftool لصور الديمو، وsha256sum (Mac/Linux) أو certutil -hashfile \<file> SHA256 (Windows) لمقارنة البصمة

إعداد الريبو

1. Repo Public باسم taqassi (موجود مسبقًا؛ تأكدي إنه Public لأن Pages وحماية الفروع مجانية للريبو العام فقط).
2. في vite.config.ts: base: '/taqassi/' (نفس اسم الريبو بالضبط).
3. Settings ← Collaborators: إضافة الزميلة.
4. Settings ← Branches: الفرع main يشترط Pull Request.
5. Settings ← Pages ← Source: GitHub Actions.

روتين العمل اليومي

git checkout main && git pull

git checkout feat/\<branch> && git merge main

\# ... شغل ...

git add . && git commit -m "Add SHA-256 hashing"

git push

بعدها Pull Request من GitHub، والثانية تراجع وتدمج. مرة باليوم على الأقل.

النشر التلقائي

الملف .github/workflows/deploy.yml، ويوقف النشر إذا فشل أي اختبار:

name: Deploy

on:

push:

branches: [main]

permissions:

contents: read

pages: write

id-token: write

jobs:

deploy:

runs-on: ubuntu-latest

environment:

name: github-pages

url: ${{ steps.deployment.outputs.page_url }}

steps:

- uses: actions/checkout\@v4
- uses: actions/setup-node\@v4

with:

node-version: 20

cache: npm

- run: npm ci
- run: npm test -- --run
- run: npm run build
- uses: actions/configure-pages\@v5
- uses: actions/upload-pages-artifact\@v3

with:

path: dist

- id: deployment

uses: actions/deploy-pages\@v4

الرابط: https\://\<username>.github.io/taqassi/، والمتابعة من تبويب Actions.

CSP للخصوصية

GitHub Pages ما يسمح بترويسات مخصصة، فنحط CSP كوسم meta في index.html. connect-src 'self' تمنع المتصفح من إرسال أي بيانات لخادم ثاني:

\<meta http-equiv="Content-Security-Policy"

content="default-src 'self'; connect-src 'self'; img-src 'self' blob: data:; style-src 'self' 'unsafe-inline'; object-src 'none'">

التجربة محليًا

الأمر

وش يسوي

npm run dev

يفتح الموقع على http\://localhost:5173 والتعديلات تظهر فورًا

npm test

يشغّل اختبارات Vitest

npm run build && npm run preview

يجرّب نسخة الإنتاج قبل أي Pull Request مهم

الخطة اليومية

أشّروا على المهام أول بأول. أي مهمة P1 تأخرت ما توقّف اللي بعدها.

اليوم 1 — التأسيس وبداية المحركات

مشترك (أول ساعة ونص) — F01

- الزميلة تقبل دعوة GitHub، ثم git clone وnpm install، وnpm run dev يشتغل عندها
- تثبيت المكتبات: npm i react-router-dom exifr jspdf وnpm i -D vitest
- كتابة types/analysis.ts وanalyzeCase() stub وCaseContext
- إنشاء الفروع feat/forensics-ui وfeat/analysis
- الاتفاق على عتبات القواعد (مثلًا 20 طلب /login خلال 60 ثانية) وقصة DEMO-001

لونا — F03 + F04

- التصميم العام: RTL، خط عربي محلي، ألوان الهوية (كحلي فحمي + فيروزي)
- Navbar + HashRouter + هيكل الصفحات الأربع
- FileUploader: سحب أو اختيار حتى 3 ملفات، حد 50MB، عرض الاسم والحجم والامتداد
- Case Form: رقم القضية واسم المحلل
- hashing.ts: SHA-256 عبر Web Crypto + زر Copy Hash
- Hash Verification إذا فيه وقت
- تجربة 30 دقيقة: PDF بنص عربي (jsPDF مقابل window\.print())، ونحسم الطريقة اليوم

العضوة الثانية — F02 + بداية F05 وF06

- deploy.yml + تفعيل Pages + base في Vite + CSP meta ← أول نشر
- logParser.ts: صيغتا Combined وCommon، استخراج IP وTimestamp وMethod وPath وStatus ورقم السطر، وعدّ الأسطر التالفة بدل التوقف
- هيكل scanPython(): يقرأ الكود كنص سطر بسطر ويتجاهل التعليقات
- ملفات اختبار صغيرة + اختبارات Vitest للـParser

تسليم اليوم 1: الموقع منشور، رفع ملف يعرض اسمه وحجمه وSHA-256، الـParser يقرأ access.log بأرقام أسطر صحيحة، وطريقة PDF محسومة.

اليوم 2 — إكمال الـFeatures (وتجميدها آخر اليوم)

لونا — إكمال F03 وF04

- Landing Page: العنوان، الوصف، «ابدأ تحليل دليل»، «جرّب تقصّي»، شارة «معالجة محلية»
- fileSignature.ts: JPG وPNG وPDF وZIP وGIF وTIFF وEXE ← Extension Mismatch
- imageMetadata.ts بـexifr: Camera، Date، GPS، Dimensions، Software، مع Empty State وتنبيه إن Metadata قابلة للتعديل
- EvidenceCard لكل ملف
- رسائل الأخطاء: نوع غير مدعوم، ملف تالف، حجم أكبر من الحد
- صفحة Results المبدئية على بيانات الـstub، مع FindingCard قابل للتوسيع

العضوة الثانية — إكمال F05 وF06

- LOG-001 Repeated Login Attempts (Sliding Window)
- LOG-002 Sensitive Paths (/admin، /.env، /.git، /wp-admin)
- LOG-003 High Error Rate (401/403/404 من مصدر واحد)
- CODE-001 Hardcoded Credentials، CODE-002 eval()/exec()، CODE-003 MD5/SHA-1
- كل Finding فيه Severity والأسطر والتفسير والتوصية
- اختبار لكل قاعدة، واختبار لملف سليم ما يطلع فيه شي
- ملفات DEMO-001 الثلاثة + جدول النتائج المتوقعة من كل ملف

مشترك (آخر ساعة)

- مراجعة شكل الـFindings الحقيقية في FindingCard
- دمج الفروع في main والتأكد من النشر
- تجميد الميزات: ما نضيف شي جديد بعد اليوم

تسليم اليوم 2: كل المحركات تشتغل بشكل مستقل واختباراتها ناجحة، وLanding وUpload والتوثيق جاهزة ومنشورة.

اليوم 3 — الربط والتقرير والديمو (أهم يوم)

العضوة الثانية — F07

- analyzeCase() الحقيقي: يحدد نوع كل ملف، يشغّل المحرك المناسب، يربط كل Finding بـevidenceId
- تجميع نتائج الملفات الثلاثة ونصوص Analysis Limitations
- اختبار DEMO-001 مقابل جدول النتائج المتوقعة

لونا — F07 + F08

- Results: الأدلة والـHashes، والـFindings حسب الملف ومستوى الخطورة
- Report Preview + حقل ملاحظات المحلل
- تصدير PDF بالطريقة المحسومة، بكل الأقسام (شوفي معايير القبول)

مشترك — جلسة الربط (F07 + F09)

- Upload ← analyzeCase() ← Results ← Report
- زر «جرّب تقصّي»: جلب ملفات public/demo وتحويلها لـFile وتمريرها على analyzeCase() (مو نتائج محفوظة)
- تجربة PDF على نتائج الديمو
- npm run build بدون أخطاء، ثم دمج ونشر

تسليم اليوم 3: الرحلة كاملة شغالة على الرابط المنشور (رفع ← تحليل ← نتائج ← PDF)، والديمو يحلل فعليًا.

اليوم 4 — الاختبار والتثبيت والمعرض (بدون ميزات جديدة)

لونا

- تحسين التصميم وRTL وEmpty States
- اختبار الجوال على الرابط المنشور
- مراجعة PDF العربي (الحروف، الاتجاه، الأقسام)
- QR Code للرابط المنشور
- تجهيز شرح الواجهة والتوثيق

العضوة الثانية

- اختبار قواعد الـLog والـScanner وضبط الـFalse Positives
- اختبار ملفات الديمو مرة أخيرة
- README: الفكرة، التشغيل، المعمارية، القواعد، الحدود
- تجهيز شرح التحليل الأمني

مشترك

- تمرير معايير القبول كلها على الرابط المنشور وإصلاح الأخطاء
- فحص الخصوصية من Network Tab + لقطة شاشة للعرض
- Tag للنسخة النهائية v1.0 على GitHub
- تسجيل فيديو احتياطي للديمو
- بروفة العرض مرتين على الرابط المنشور

تسليم اليوم 4: رابط مستقر، QR Code جاهز، ونسخة v1.0 موثّقة.

متى نشتغل مع بعض

الوقت

المهمة المشتركة

ليش؟

يوم 1 — أول ساعة ونص

Types وanalyzeCase() stub والفروع

نتفق على المدخلات والمخرجات، وبعدها نشتغل باستقلال

آخر كل يوم — 15 دقيقة

Pull Request ودمج في main

تعارضات صغيرة يومية أسهل بكثير من دمج كبير بالنهاية

يوم 2 — آخر ساعة

مراجعة الـFindings وتجميد الميزات

عشان ما تظهر مشاكل ربط يوم 3

يوم 3 — أغلب اليوم

الربط و«جرّب تقصّي» وPDF

الأجزاء تعتمد على بعضها

يوم 4 — النهاية

QA والبروفة

التأكد من جاهزية العرض

أصعب مهمتين: analyzeCase() وربط المحركات، ثم PDF العربي. إذا وحدة تعطلت أكثر من ساعة في أي مهمة، تشتغلون عليها سوا بدل ما تظل تحاول لحالها.

معايير القبول

المشروع ما يعتبر مكتمل إلا إذا نجحت كل هذي الاختبارات على الرابط المنشور في اليوم 4.

الميزة

اختبار القبول

المسؤولة

SHA-256

نفس الملف يعطي نفس البصمة، وتطابق certutil أو sha256sum

لونا

Hash Verification

البصمة الصحيحة ← Match، الخاطئة ← Mismatch

لونا

Magic Bytes

ملف PDF اسمه report.jpg يظهر Extension Mismatch

لونا

EXIF

يستخرج البيانات الموجودة (نقارنها بـexiftool)، ويعرض Empty State لما تغيب

لونا

Log Analysis

القواعد الثلاث تطلع على access.log بأرقام أسطر صحيحة، وLog سليم ما يطلع فيه شي

الثانية

Python Scanner

Hardcoded Password في login.py برقم السطر، وملف سليم ما يطلع فيه شي

الثانية

جرّب تقصّي

ضغطة واحدة تحلل الملفات الثلاثة فعليًا وتطابق جدول النتائج المتوقعة

مشترك

التقرير

PDF مقروء فيه: Case Information، Evidence Details، Integrity، Metadata، Findings، Evidence References، Recommendations، Analyst Notes، Analysis Limitations

لونا

الخصوصية

Network Tab أثناء الرفع والتحليل والتصدير ما فيه أي طلب يحمل محتوى الدليل، وما فيه مخالفات CSP في Console

الثانية

الجوال

الرحلة كاملة تشتغل من الجوال على الرابط المنشور

لونا

Error Handling

رسالة مفهومة لملف غير مدعوم أو تالف أو أكبر من 50MB

مشترك

المخاطر والخطة البديلة

الخطر

الحل

PDF العربي يطلع مقطّع في jsPDF

صفحة تقرير HTML منسقة للطباعة + window\.print() ← حفظ كـPDF. ينحسم يوم 1

SHA-256 يتعطل على الجوال

crypto.subtle يحتاج HTTPS. الجوال يُجرَّب على رابط GitHub Pages، مو على IP الشبكة

Refresh يطلّع 404

HashRouter بدل BrowserRouter

الموقع المنشور فاضي أو بدون ستايل

base: '/taqassi/' في vite.config.ts لازم يطابق اسم الريبو

الخط أو مكتبة تنمنع بسبب CSP

كل الموارد محلية، لا Google Fonts ولا CDN

تعارضات Git على نفس الملف

كل وحدة بمجلداتها، وtypes/analysis.ts ما يتعدل إلا باتفاق

الـScanner يطلّع False Positives كثيرة

تجاهل التعليقات، والنصوص تقول Potential، والتقرير يذكر الحدود

إذا تأخرنا

- EXIF أو Magic Bytes تأخرت ← ما توقّف الربط، نكمل بدونها ونرجع لها إذا بقي وقت.
- Landing Page تأخرت ← نسخة بسيطة: عنوان ووصف والزرين.
- التقرير تأخر ← صفحة تقرير HTML للطباعة بدل الـPDF المبني بالمكتبة.
- القضية بثلاثة ملفات ما اكتملت ← «جرّب تقصّي» على access.log بس.

P0 ما ينحذف: الرفع، SHA-256، تحليل الـLog، الـScanner، النتائج، الديمو، التقرير، والنشر.

تجهيز العرض والمعرض

العرض دقيقتين على الرابط المنشور، بقضية واحدة بدل ثلاث تجارب منفصلة. كل وحدة تشرح جزئها.

الوقت

المحتوى

مين تشرح

0:00–0:20

المشكلة: المحلل يحتاج أدوات متفرقة لتوثيق الدليل وتحليله وكتابة تقريره

لونا

0:20–0:50

«جرّب تقصّي» ← قضية DEMO-001 بملفاتها الثلاثة، وSHA-256 وتوقيع الملف وEXIF

لونا

0:50–1:30

Finding من الـLog (Repeated Login) وFinding من الكود (Hardcoded Password) مع السطر والتوصية

الثانية

1:30–2:00

تنزيل التقرير، ثم Network Tab الفاضي كدليل على المعالجة المحلية

الثانية

- الموقع منشور على GitHub Pages ويفتح من الجوال
- QR Code مطبوع للزوار
- GitHub Repo مع README وTag v1.0
- تقرير PDF جاهز للقضية التجريبية (نسخة احتياطية على الجهاز)
- لقطات شاشة للنتائج ولاختبار الخصوصية
- فيديو احتياطي إذا تعطل الإنترنت
- جواب جاهز للأسئلة المتوقعة: ليش بدون سيرفر؟ وش حدود الفحص؟ وش التطوير القادم (NCA، ELA، قضايا متعددة)؟

حاوله الى .md عشان اعطيه كلود 