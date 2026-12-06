# sqlmap

[![.github/workflows/tests.yml](https://github.com/sqlmapproject/sqlmap/actions/workflows/tests.yml/badge.svg)](https://github.com/sqlmapproject/sqlmap/actions/workflows/tests.yml) [![Python 2.7|3.x](https://img.shields.io/badge/python-2.7|3.x-yellow.svg)](https://www.python.org/) [![License](https://img.shields.io/badge/license-GPLv2-red.svg)](https://raw.githubusercontent.com/sqlmapproject/sqlmap/master/LICENSE) [![x](https://img.shields.io/badge/x-@sqlmap-blue.svg)](https://x.com/sqlmap)


<div dir=rtl>



برنامه `sqlmap`، یک برنامه‌ی تست نفوذ منبع باز است که فرآیند تشخیص و اکسپلویت پایگاه های داده با مشکل امنیتی SQL Injection را بطور خودکار انجام می دهد. این برنامه مجهز به موتور تشخیص قدرتمندی می‌باشد. همچنین دارای طیف گسترده‌ای از اسکریپت ها می‌باشد که برای متخصصان تست نفوذ کار کردن با بانک اطلاعاتی را راحت‌تر می‌کند. از جمع‌آوری اطلاعات درباره بانک داده تا دسترسی به داده های سیستم و اجرای دستورات از طریق ارتباط Out Of Band در سیستم عامل را امکان پذیر می‌کند.


تصویر محیط ابزار
----


<div dir=ltr>



![Screenshot](https://raw.github.com/wiki/sqlmapproject/sqlmap/images/sqlmap_screenshot.png)


<div dir=rtl>

برای نمایش [مجموعه ای از اسکریپت‌ها](https://github.com/sqlmapproject/sqlmap/wiki/Screenshots) می‌توانید از دانشنامه دیدن کنید.


نصب
----

برای دانلود آخرین نسخه tarball، با کلیک در [اینجا](https://github.com/sqlmapproject/sqlmap/tarball/master) یا دانلود آخرین نسخه zipball با کلیک در [اینجا](https://github.com/sqlmapproject/sqlmap/zipball/master) میتوانید این کار را انجام دهید.


نحوه استفاده
----


برای دریافت لیست آرگومان‌های اساسی می‌توانید از دستور زیر استفاده کنید:



<div dir=ltr>


```
    python sqlmap.py -h
```

    
    
    
<div dir=rtl>
    
    
برای دریافت لیست تمامی آرگومان‌ها می‌توانید از دستور زیر استفاده کنید:

<div dir=ltr>

    
```
    python sqlmap.py -hh
```
    
    
<div dir=rtl>
    

برای اجرای سریع و ساده ابزار می توانید از [اینجا](https://asciinema.org/a/46601) استفاده کنید. برای دریافت اطلاعات بیشتر در رابطه با قابلیت ها، امکانات قابل پشتیبانی و لیست کامل امکانات و دستورات همراه با مثال می‌توانید به [راهنمای](https://github.com/sqlmapproject/sqlmap/wiki/Usage) `sqlmap` سر بزنید.


نویسندگان
----

* Miroslav Stampar ([@stamparm](https://github.com/stamparm)) — هم‌نویسنده، توسعه‌دهنده‌ی ارشد و نگهدارنده‌ی پروژه
* Bernardo Damele Assumpcao Guimaraes ([@inquisb](https://github.com/inquisb)) — هم‌نویسنده و توسعه‌دهنده‌ی ارشد در سال‌های نخست

لینک‌ها
----


* خانه: https://sqlmap.org
* دانلود: [.tar.gz](https://github.com/sqlmapproject/sqlmap/tarball/master) یا [.zip](https://github.com/sqlmapproject/sqlmap/zipball/master)
* فید RSS کامیت‌ها: https://github.com/sqlmapproject/sqlmap/commits/master.atom
* پیگیری مشکلات: https://github.com/sqlmapproject/sqlmap/issues
* راهنمای کاربران: https://github.com/sqlmapproject/sqlmap/wiki
* سوالات متداول: https://github.com/sqlmapproject/sqlmap/wiki/FAQ
* توییتر: [@sqlmap](https://x.com/sqlmap)
* رسانه: [https://www.youtube.com/user/inquisb/videos](https://www.youtube.com/user/inquisb/videos)
* زمین تمرین: https://sekumart.sekuripy.hr
* پژوهش: https://www.sekuripy.hr/labs/sqlmap/#research
* تصاویر: https://github.com/sqlmapproject/sqlmap/wiki/Screenshots
