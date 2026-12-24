package main

// 软件许可页文案：按当前界面语言切换（AGPL-3.0 声明与源码链接）。
var licenseTexts = map[string]string{
	"zh": "GNU Affero General Public License v3.0 or later (AGPL-3.0-or-later)\n\n" +
		"Copyright (C) 2026 pikachuren\n\n" +
		"本程序是自由软件：你可以依据自由软件基金会发布的 GNU Affero 通用公共许可证\n" +
		"（第 3 版或你选择的任何更高版本）的条款重新分发和/或修改它。\n\n" +
		"本程序的发布是希望它有用，但不提供任何担保；甚至不提供适销性或\n" +
		"特定用途适用性的默示担保。详情请参阅 GNU Affero 通用公共许可证。\n\n" +
		"你应该已经随本程序收到 GNU Affero 通用公共许可证的副本；如果没有，\n" +
		"请参阅 <https://www.gnu.org/licenses/>。\n\n" +
		"许可证全文（official license text）\n" +
		"https://www.gnu.org/licenses/agpl-3.0.txt\n\n" +
		"源代码（AGPL 第 13 条要求的 Corresponding Source）\n" +
		"https://github.com/PIKACHUIM/CertumSigner\n",
	"zh-TW": "GNU Affero General Public License v3.0 or later (AGPL-3.0-or-later)\n\n" +
		"Copyright (C) 2026 pikachuren\n\n" +
		"本程式是自由軟體：你可以依據自由軟體基金會所發布的 GNU Affero 通用公共授權條款\n" +
		"（第 3 版或你選擇的任何更新版本）的條款重新散布和/或修改它。\n\n" +
		"本程式的散布是希望它有用，但不提供任何擔保；甚至不提供可商用性或\n" +
		"特定用途適用性的默示擔保。詳情請參閱 GNU Affero 通用公共授權條款。\n\n" +
		"你應該已隨本程式收到 GNU Affero 通用公共授權條款的副本；如果沒有，\n" +
		"請參閱 <https://www.gnu.org/licenses/>。\n\n" +
		"授權條款全文（official license text）\n" +
		"https://www.gnu.org/licenses/agpl-3.0.txt\n\n" +
		"原始碼（AGPL 第 13 條要求的 Corresponding Source）\n" +
		"https://github.com/PIKACHUIM/CertumSigner\n",
	"en": "GNU Affero General Public License v3.0 or later (AGPL-3.0-or-later)\n\n" +
		"Copyright (C) 2026 pikachuren\n\n" +
		"This program is free software: you can redistribute it and/or modify it\n" +
		"under the terms of the GNU Affero General Public License as published by\n" +
		"the Free Software Foundation, either version 3 of the License, or (at your\n" +
		"option) any later version.\n\n" +
		"This program is distributed in the hope that it will be useful, but WITHOUT\n" +
		"ANY WARRANTY; without even the implied warranty of MERCHANTABILITY or\n" +
		"FITNESS FOR A PARTICULAR PURPOSE.  See the GNU Affero General Public\n" +
		"License for more details.\n\n" +
		"You should have received a copy of the GNU Affero General Public License\n" +
		"along with this program.  If not, see <https://www.gnu.org/licenses/>.\n\n" +
		"Full license text\n" +
		"https://www.gnu.org/licenses/agpl-3.0.txt\n\n" +
		"Corresponding Source (required by AGPL section 13)\n" +
		"https://github.com/PIKACHUIM/CertumSigner\n",
	"ja": "GNU Affero General Public License v3.0 or later (AGPL-3.0-or-later)\n\n" +
		"Copyright (C) 2026 pikachuren\n\n" +
		"本プログラムはフリーソフトウェアです。フリーソフトウェア財団が公開する\n" +
		"GNU Affero 一般公衆利用許諾書（第 3 版、またはそれ以降の任意の版）の条件の下で、\n" +
		"本プログラムを再配布および／または変更できます。\n\n" +
		"本プログラムは有用であることを願って配布されていますが、いかなる保証も\n" +
		"ありません。商品性や特定目的への適合性についての黙示的な保証も含みません。\n" +
		"詳細は GNU Affero 一般公衆利用許諾書をご覧ください。\n\n" +
		"本プログラムと共に GNU Affero 一般公衆利用許諾書の写しを受け取っているはずです。\n" +
		"もし受け取っていない場合は <https://www.gnu.org/licenses/> をご覧ください。\n\n" +
		"ライセンス全文（official license text）\n" +
		"https://www.gnu.org/licenses/agpl-3.0.txt\n\n" +
		"対応ソース（AGPL 第 13 条が求める Corresponding Source）\n" +
		"https://github.com/PIKACHUIM/CertumSigner\n",
	"ko": "GNU Affero General Public License v3.0 or later (AGPL-3.0-or-later)\n\n" +
		"Copyright (C) 2026 pikachuren\n\n" +
		"이 프로그램은 자유 소프트웨어입니다. 자유 소프트웨어 재단이 공표한\n" +
		"GNU Affero 일반 공중 사용 허가서(제3판 또는 그 이후의 어떤 판)의 조건에 따라\n" +
		"이 프로그램을 재배포하거나 수정할 수 있습니다.\n\n" +
		"이 프로그램은 유용할 것을 바라며 배포되지만 어떠한 보증도 하지 않습니다.\n" +
		"상품성 또는 특정 목적 적합성에 대한 묵시적 보증도 포함하지 않습니다.\n" +
		"자세한 내용은 GNU Affero 일반 공중 사용 허가서를 참고하세요.\n\n" +
		"이 프로그램과 함께 GNU Affero 일반 공중 사용 허가서 사본을 받았을 것입니다.\n" +
		"받지 않았다면 <https://www.gnu.org/licenses/>를 참고하세요.\n\n" +
		"라이선스 전문(official license text)\n" +
		"https://www.gnu.org/licenses/agpl-3.0.txt\n\n" +
		"해당 소스(AGPL 제13조가 요구하는 Corresponding Source)\n" +
		"https://github.com/PIKACHUIM/CertumSigner\n",
	"fr": "GNU Affero General Public License v3.0 or later (AGPL-3.0-or-later)\n\n" +
		"Copyright (C) 2026 pikachuren\n\n" +
		"Ce programme est un logiciel libre : vous pouvez le redistribuer et/ou le modifier\n" +
		"selon les termes de la GNU Affero General Public License telle que publiée par la\n" +
		"Free Software Foundation, soit la version 3 de la licence, soit (à votre choix)\n" +
		"toute version ultérieure.\n\n" +
		"Ce programme est distribué dans l'espoir qu'il sera utile, mais SANS AUCUNE GARANTIE,\n" +
		"sans même la garantie implicite de COMMERCIALISATION ou d'ADAPTATION À UN USAGE\n" +
		"PARTICULIER. Consultez la GNU Affero General Public License pour plus de détails.\n\n" +
		"Vous devez avoir reçu une copie de la GNU Affero General Public License avec ce\n" +
		"programme ; sinon, consultez <https://www.gnu.org/licenses/>.\n\n" +
		"Texte complet de la licence (official license text)\n" +
		"https://www.gnu.org/licenses/agpl-3.0.txt\n\n" +
		"Code source correspondant (exigé par l'article 13 de l'AGPL)\n" +
		"https://github.com/PIKACHUIM/CertumSigner\n",
	"de": "GNU Affero General Public License v3.0 or later (AGPL-3.0-or-later)\n\n" +
		"Copyright (C) 2026 pikachuren\n\n" +
		"Dieses Programm ist freie Software: Sie können es unter den Bedingungen der\n" +
		"GNU Affero General Public License, wie von der Free Software Foundation\n" +
		"veröffentlicht, entweder Version 3 der Lizenz oder (nach Ihrer Wahl) jede\n" +
		"spätere Version, weiterverbreiten und/oder ändern.\n\n" +
		"Dieses Programm wird in der Hoffnung verteilt, dass es nützlich ist, jedoch OHNE\n" +
		"JEDE GEWÄHRLEISTUNG, auch ohne die implizite Gewährleistung der MARKTFÄHIGKEIT\n" +
		"oder der EIGNUNG FÜR EINEN BESTIMMTEN ZWECK. Siehe die GNU Affero General Public\n" +
		"License für weitere Einzelheiten.\n\n" +
		"Sie sollten zusammen mit diesem Programm eine Kopie der GNU Affero General Public\n" +
		"License erhalten haben. Falls nicht, siehe <https://www.gnu.org/licenses/>.\n\n" +
		"Vollständiger Lizenztext (official license text)\n" +
		"https://www.gnu.org/licenses/agpl-3.0.txt\n\n" +
		"Entsprechender Quellcode (von AGPL Abschnitt 13 gefordert)\n" +
		"https://github.com/PIKACHUIM/CertumSigner\n",
	"es": "GNU Affero General Public License v3.0 or later (AGPL-3.0-or-later)\n\n" +
		"Copyright (C) 2026 pikachuren\n\n" +
		"Este programa es software libre: puede redistribuirlo y/o modificarlo bajo los\n" +
		"términos de la Licencia Pública General Affero de GNU tal como la publica la Free\n" +
		"Software Foundation, ya sea la versión 3 de la licencia o (a su elección) cualquier\n" +
		"versión posterior.\n\n" +
		"Este programa se distribuye con la esperanza de que sea útil, pero SIN NINGUNA\n" +
		"GARANTÍA, ni siquiera la garantía implícita de COMERCIALIZACIÓN o IDONEIDAD PARA UN\n" +
		"PROPÓSITO PARTICULAR. Consulte la Licencia Pública General Affero de GNU para más\n" +
		"detalles.\n\n" +
		"Debería haber recibido una copia de la Licencia Pública General Affero de GNU junto\n" +
		"con este programa; si no, consulte <https://www.gnu.org/licenses/>.\n\n" +
		"Texto completo de la licencia (official license text)\n" +
		"https://www.gnu.org/licenses/agpl-3.0.txt\n\n" +
		"Código fuente correspondiente (exigido por la sección 13 de la AGPL)\n" +
		"https://github.com/PIKACHUIM/CertumSigner\n",
	"it": "GNU Affero General Public License v3.0 or later (AGPL-3.0-or-later)\n\n" +
		"Copyright (C) 2026 pikachuren\n\n" +
		"Questo programma è software libero: puoi ridistribuirlo e/o modificarlo secondo i\n" +
		"termini della GNU Affero General Public License pubblicata dalla Free Software\n" +
		"Foundation, versione 3 della licenza o (a tua scelta) qualsiasi versione successiva.\n\n" +
		"Questo programma è distribuito nella speranza che sia utile, ma SENZA ALCUNA\n" +
		"GARANZIA, neppure la garanzia implicita di COMMERCIABILITÀ o IDONEITÀ A UNO SCOPO\n" +
		"PARTICOLARE. Consulta la GNU Affero General Public License per maggiori dettagli.\n\n" +
		"Dovresti aver ricevuto una copia della GNU Affero General Public License insieme a\n" +
		"questo programma; in caso contrario vedi <https://www.gnu.org/licenses/>.\n\n" +
		"Testo completo della licenza (official license text)\n" +
		"https://www.gnu.org/licenses/agpl-3.0.txt\n\n" +
		"Codice sorgente corrispondente (richiesto dalla sezione 13 dell'AGPL)\n" +
		"https://github.com/PIKACHUIM/CertumSigner\n",
	"pt": "GNU Affero General Public License v3.0 or later (AGPL-3.0-or-later)\n\n" +
		"Copyright (C) 2026 pikachuren\n\n" +
		"Este programa é software livre: você pode redistribuí-lo e/ou modificá-lo sob os\n" +
		"termos da Licença Pública Geral Affero da GNU, publicada pela Free Software\n" +
		"Foundation, seja a versão 3 da licença ou (a seu critério) qualquer versão posterior.\n\n" +
		"Este programa é distribuído na esperança de que seja útil, mas SEM QUALQUER\n" +
		"GARANTIA, nem mesmo a garantia implícita de COMERCIABILIDADE ou ADEQUAÇÃO A UM\n" +
		"PROPÓSITO ESPECÍFICO. Consulte a Licença Pública Geral Affero da GNU para mais\n" +
		"detalhes.\n\n" +
		"Você deve ter recebido uma cópia da Licença Pública Geral Affero da GNU junto com\n" +
		"este programa; caso contrário, consulte <https://www.gnu.org/licenses/>.\n\n" +
		"Texto completo da licença (official license text)\n" +
		"https://www.gnu.org/licenses/agpl-3.0.txt\n\n" +
		"Código-fonte correspondente (exigido pela seção 13 da AGPL)\n" +
		"https://github.com/PIKACHUIM/CertumSigner\n",
	"ru": "GNU Affero General Public License v3.0 or later (AGPL-3.0-or-later)\n\n" +
		"Copyright (C) 2026 pikachuren\n\n" +
		"Эта программа является свободным программным обеспечением: вы можете\n" +
		"распространять её и/или изменять на условиях GNU Affero General Public License,\n" +
		"опубликованной Фондом свободного программного обеспечения, версии 3 или\n" +
		"(по вашему выбору) любой более поздней версии.\n\n" +
		"Эта программа распространяется в надежде, что она окажется полезной, но БЕЗ\n" +
		"КАКИХ-ЛИБО ГАРАНТИЙ, даже без подразумеваемых гарантий ТОВАРНОЙ ПРИГОДНОСТИ или\n" +
		"ПРИГОДНОСТИ ДЛЯ КОНКРЕТНОЙ ЦЕЛИ. Подробности см. в GNU Affero General Public\n" +
		"License.\n\n" +
		"Вы должны были получить копию GNU Affero General Public License вместе с этой\n" +
		"программой; если нет, см. <https://www.gnu.org/licenses/>.\n\n" +
		"Полный текст лицензии (official license text)\n" +
		"https://www.gnu.org/licenses/agpl-3.0.txt\n\n" +
		"Соответствующий исходный код (требуется разделом 13 AGPL)\n" +
		"https://github.com/PIKACHUIM/CertumSigner\n",
	"pl": "GNU Affero General Public License v3.0 or later (AGPL-3.0-or-later)\n\n" +
		"Copyright (C) 2026 pikachuren\n\n" +
		"Ten program jest wolnym oprogramowaniem: możesz go rozpowszechniać i/lub\n" +
		"modyfikować na warunkach licencji GNU Affero General Public License opublikowanej\n" +
		"przez Free Software Foundation, w wersji 3 licencji lub (według twojego wyboru)\n" +
		"dowolnej późniejszej wersji.\n\n" +
		"Ten program jest rozpowszechniany w nadziei, że będzie użyteczny, ale BEZ\n" +
		"JAKIEJKOLWIEK GWARANCJI, nawet domyślnej gwarancji PRZYDATNOŚCI HANDLOWEJ lub\n" +
		"PRZYDATNOŚCI DO OKREŚLONEGO CELU. Szczegóły znajdują się w GNU Affero General\n" +
		"Public License.\n\n" +
		"Powinieneś otrzymać kopię GNU Affero General Public License razem z tym programem;\n" +
		"jeśli nie, zobacz <https://www.gnu.org/licenses/>.\n\n" +
		"Pełny tekst licencji (official license text)\n" +
		"https://www.gnu.org/licenses/agpl-3.0.txt\n\n" +
		"Odpowiadający kod źródłowy (wymagany przez sekcję 13 AGPL)\n" +
		"https://github.com/PIKACHUIM/CertumSigner\n",
}

func licenseText(lang string) string {
	if text, ok := licenseTexts[lang]; ok {
		return text
	}
	return licenseNotice
}
