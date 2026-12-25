using System.Collections.Frozen;

namespace NineLives.Core.Services;

/// <summary>
/// The endings of two parts under which anyone can have a name, as of October 2026. "contoso.co.uk" and "fabrikam.co.uk"
/// belong to different companies, and so do two sites of a hoster, such as "contoso.pages.dev".
/// </summary>
internal static class PublicSuffixes
{
    // From the Public Suffix List (https://publicsuffix.org). The last part, and those that can be in front of it.
    private const string OfRegistries =
        "ac:com,edu,gov,mil,net,org ae:ac,co,gov,mil,net,org,sch aero:accident-investigation,accident-prevention,aerobatic,aeroclub,aerodrome,agents" +
        ",air-surveillance,air-traffic-control,aircraft,airline,airport,airtraffic,ambulance,association,author,ballooning,broker,caa,cargo,catering" +
        ",certification,championship,charter,civilaviation,club,conference,consultant,consulting,control,council,crew,design,dgca,educator,emergency,engine" +
        ",engineer,entertainment,equipment,exchange,express,federation,flight,freight,fuel,gliding,government,groundhandling,group,hanggliding,homebuilt" +
        ",insurance,journal,journalist,leasing,logistics,magazine,maintenance,marketplace,media,microlight,modelling,navigation,parachuting,paragliding" +
        ",passenger-association,pilot,press,production,recreation,repbody,res,research,rotorcraft,safety,scientist,services,show,skydiving,software,student" +
        ",taxi,trader,trading,trainer,union,workinggroup,works af:com,edu,gov,net,org ag:co,com,net,nom,org ai:com,net,off,org al:com,edu,gov,mil,net,org am:co" +
        ",com,commune,net,org ao:co,ed,edu,gov,gv,it,og,org,pb ar:bet,com,coop,edu,gob,gov,int,mil,musica,mutual,net,org,seg,senasa,tur arpa:e164,home,in-addr" +
        ",ip6,iris,uri,urn as:gov at:ac,co,gv,or au:act,asn,com,conf,edu,gov,id,net,nsw,nt,org,oz,qld,sa,tas,vic,wa aw:com az:biz,co,com,edu,gov,info,int,mil" +
        ",name,net,org,pp,pro ba:com,edu,gov,mil,net,org bb:biz,co,com,edu,gov,info,net,org,store,tv bd:ac,ai,co,com,edu,gov,id,info,it,mil,net,org,sch,tv be:ac" +
        " bf:gov bg:0,1,2,3,4,5,6,7,8,9,a,b,c,d,e,f,g,h,i,j,k,l,m,n,o,p,q,r,s,t,u,v,w,x,y,z bh:com,edu,gov,net,org bi:co,com,edu,or,org bj:africa,agro" +
        ",architectes,assur,avocats,co,com,eco,econo,edu,info,loisirs,money,net,org,ote,restaurant,resto,tourism,univ bm:com,edu,gov,net,org bn:com,edu,gov,net" +
        ",org bo:academia,agro,arte,blog,bolivia,ciencia,com,cooperativa,democracia,deporte,ecologia,economia,edu,empresa,gob,ia,indigena,industria,info,int" +
        ",medicina,mil,movimiento,musica,natural,net,nombre,noticias,org,patria,plurinacional,politica,profesional,pueblo,revista,salud,tecnologia,tksat" +
        ",transporte,tv,web,wiki br:9guacu,abc,adm,adv,agr,aju,am,anani,aparecida,api,app,arq,art,ato,b,barueri,belem,bet,bhz,bib,bio,blog,bmd,boavista,bsb" +
        ",campinagrande,campinas,caxias,cim,cng,cnt,com,contagem,coop,coz,cri,cuiaba,curitiba,def,des,det,dev,ecn,eco,edu,emp,enf,eng,esp,etc,eti,far,feira" +
        ",flog,floripa,fm,fnd,fortal,fot,foz,fst,g12,geo,ggf,goiania,gov,gru,ia,imb,ind,inf,jab,jampa,jdf,joinville,jor,jus,leg,leilao,lel,log,londrina,macapa" +
        ",maceio,manaus,maringa,mat,med,mil,morena,mp,mus,natal,net,niteroi,not,ntr,odo,ong,org,osasco,palmas,poa,ppg,pro,psc,psi,pvh,qsl,radio,rec,recife,rep" +
        ",ribeirao,rio,riobranco,riopreto,salvador,sampa,santamaria,santoandre,saobernardo,saogonca,seg,sjc,slg,slz,social,sorocaba,srv,taxi,tc,tec,teo,the,tmp" +
        ",trd,tur,tv,udi,vet,vix,vlog,wiki,xyz,zlg bs:com,edu,gov,net,org bt:com,edu,gov,net,org bw:ac,co,gov,net,org by:com,gov,mil,of bz:co,com,edu,gov,net" +
        ",org ca:ab,bc,gc,mb,nb,nf,nl,ns,nt,nu,on,pe,qc,sk,yk cd:gov ci:ac,asso,co,com,ed,edu,go,gouv,int,net,or,org cl:co,gob,gov,mil cm:co,com,gov,net cn:ac" +
        ",ah,bj,com,cq,edu,fj,gd,gov,gs,gx,gz,ha,hb,he,hi,hk,hl,hn,jl,js,jx,ln,mil,mo,net,nm,nx,org,qh,sc,sd,sh,sn,sx,tj,tw,xj,xz,yn,zj co:com,edu,gov,mil,net" +
        ",nom,org cr:ac,co,ed,fi,go,or,sa cu:com,edu,gob,inf,nat,net,org cv:com,edu,id,int,net,nome,org,publ cw:com,edu,net,org cx:gov cy:ac,biz,com,ekloges" +
        ",gov,ltd,mil,net,org,press,pro,tm cz:gov dm:co,com,edu,gov,net,org do:art,com,edu,gob,gov,mil,net,org,sld,web dz:art,asso,com,edu,gov,net,org,pol,soc" +
        ",tm ec:abg,adm,agron,arqt,art,bar,chef,com,cont,cpa,cue,dent,dgn,disco,doc,edu,eng,esm,fin,fot,gal,gob,gov,gye,ibr,info,k12,lat,loj,med,mil,mktg,mon" +
        ",net,ntr,odont,org,pro,prof,psic,psiq,pub,rio,rrpp,sal,tech,tul,tur,uio,vet,xxx ee:aip,com,edu,fie,gov,lib,med,org,pri,riik eg:ac,com,edu,eun,gov,info" +
        ",me,mil,name,net,org,sci,sport,tv es:com,edu,gob,nom,org et:biz,com,edu,gov,info,name,net,org fi:aland fj:ac,biz,com,edu,gov,id,info,mil,name,net,org" +
        ",pro fm:com,edu,net,org fr:asso,avoues,cci,com,gouv,greta,huissier-justice,nom,prd,tm gd:edu,gov ge:com,cyb,edu,gov,llc,net,online,org,pvt,school,tnx" +
        " gg:co,net,org gh:biz,com,edu,gov,mil,net,org gi:com,edu,gov,ltd,mod,org gl:co,com,edu,net,org gn:ac,com,edu,gov,net,org gp:asso,com,edu,mobi,net,org" +
        " gr:com,edu,gov,net,org gt:com,edu,gob,ind,mil,net,org gu:com,edu,gov,guam,info,net,org,web gy:co,com,edu,gov,net,org hk:com,edu,gov,idv,net,org hn:com" +
        ",edu,gob,mil,net,org hr:com,from,iz,name ht:adult,art,asso,com,coop,edu,firm,gouv,info,med,net,org,perso,pol,pro,rel,shop hu:2000,agrar,bolt,casino" +
        ",city,co,erotica,erotika,film,forum,games,hotel,info,ingatlan,jogasz,konyvelo,lakas,media,news,org,priv,reklam,sex,shop,sport,suli,szex,tm,tozsde" +
        ",utazas,video id:ac,ai,biz,co,desa,go,kop,mil,my,net,or,ponpes,sch,web ie:gov il:ac,co,gov,idf,k12,muni,net,org im:ac,co,com,net,org,tt,tv in:5g,6g,ac" +
        ",aero,ai,alumni,am,bank,bihar,biz,business,ca,cn,co,com,coop,cs,delhi,dr,edu,er,fin,firm,gen,gov,gujarat,ind,info,int,internet,io,me,mil,net,nic,org" +
        ",pg,post,pro,res,school,travel,tv,ub,uk,up,us int:eu io:co,com,edu,gov,mil,net,nom,org iq:com,edu,gov,mil,net,org ir:ac,co,gov,id,net,org,sch it:abr" +
        ",abruzzo,ag,agrigento,al,alessandria,alto-adige,altoadige,an,ancona,andria-barletta-trani,andria-trani-barletta,andriabarlettatrani" +
        ",andriatranibarletta,ao,aosta-valley,aosta,aostavalley,aoste,ap,aq,ar,arezzo,ascoli-piceno,ascolipiceno,asti,at,av,avellino,ba,balsan-sudtirol" +
        ",balsan-suedtirol,balsan,bari,barletta-trani-andria,barlettatraniandria,bas,basilicata,belluno,benevento,bergamo,bg,bi,biella,bl,bn,bo,bologna" +
        ",bolzano-altoadige,bolzano,bozen-sudtirol,bozen-suedtirol,bozen,br,brescia,brindisi,bs,bt,bulsan-sudtirol,bulsan-suedtirol,bulsan,bz,ca,cagliari,cal" +
        ",calabria,caltanissetta,cam,campania,campidano-medio,campidanomedio,campobasso,carbonia-iglesias,carboniaiglesias,carrara-massa,carraramassa,caserta" +
        ",catania,catanzaro,cb,ce,cesena-forli,cesenaforli,ch,chieti,ci,cl,cn,co,como,cosenza,cr,cremona,crotone,cs,ct,cuneo,cz,dell-ogliastra,dellogliastra" +
        ",edu,emilia-romagna,emiliaromagna,emr,en,enna,fc,fe,fermo,ferrara,fg,fi,firenze,florence,fm,foggia,forli-cesena,forlicesena,fr,friuli-v-giulia" +
        ",friuli-ve-giulia,friuli-vegiulia,friuli-venezia-giulia,friuli-veneziagiulia,friuli-vgiulia,friuliv-giulia,friulive-giulia,friulivegiulia" +
        ",friulivenezia-giulia,friuliveneziagiulia,friulivgiulia,frosinone,fvg,ge,genoa,genova,go,gorizia,gov,gr,grosseto,iglesias-carbonia,iglesiascarbonia,im" +
        ",imperia,is,isernia,kr,la-spezia,laquila,laspezia,latina,laz,lazio,lc,le,lecce,lecco,li,lig,liguria,livorno,lo,lodi,lom,lombardia,lombardy,lt,lu" +
        ",lucania,lucca,macerata,mantova,mar,marche,massa-carrara,massacarrara,matera,mb,mc,me,medio-campidano,mediocampidano,messina,mi,milan,milano,mn,mo" +
        ",modena,mol,molise,monza-brianza,monza-e-della-brianza,monza,monzabrianza,monzaebrianza,monzaedellabrianza,ms,mt,na,naples,napoli,no,novara,nu,nuoro" +
        ",og,ogliastra,olbia-tempio,olbiatempio,or,oristano,ot,pa,padova,padua,palermo,parma,pavia,pc,pd,pe,perugia,pesaro-urbino,pesarourbino,pescara,pg,pi" +
        ",piacenza,piedmont,piemonte,pisa,pistoia,pmn,pn,po,pordenone,potenza,pr,prato,pt,pu,pug,puglia,pv,pz,ra,ragusa,ravenna,rc,re,reggio-calabria" +
        ",reggio-emilia,reggiocalabria,reggioemilia,rg,ri,rieti,rimini,rm,rn,ro,roma,rome,rovigo,sa,salerno,sar,sardegna,sardinia,sassari,savona,si,sic,sicilia" +
        ",sicily,siena,siracusa,so,sondrio,sp,sr,ss,su,sud-sardegna,sudsardegna,suedtirol,sv,ta,taa,taranto,te,tempio-olbia,tempioolbia,teramo,terni,tn,to" +
        ",torino,tos,toscana,tp,tr,trani-andria-barletta,trani-barletta-andria,traniandriabarletta,tranibarlettaandria,trapani,trentin-sud-tirol" +
        ",trentin-sudtirol,trentin-sued-tirol,trentin-suedtirol,trentino-a-adige,trentino-aadige,trentino-alto-adige,trentino-altoadige,trentino-s-tirol" +
        ",trentino-stirol,trentino-sud-tirol,trentino-sudtirol,trentino-sued-tirol,trentino-suedtirol,trentino,trentinoa-adige,trentinoaadige" +
        ",trentinoalto-adige,trentinoaltoadige,trentinos-tirol,trentinostirol,trentinosud-tirol,trentinosued-tirol,trentinosuedtirol,trentinsud-tirol" +
        ",trentinsudtirol,trentinsued-tirol,trentinsuedtirol,trento,treviso,trieste,ts,turin,tuscany,tv,ud,udine,umb,umbria,urbino-pesaro,urbinopesaro,va" +
        ",val-d-aosta,val-daosta,vald-aosta,valle-aosta,valle-d-aosta,valle-daosta,valleaosta,valled-aosta,valledaosta,vallee-aoste,vallee-d-aoste,valleeaoste" +
        ",valleedaoste,vao,varese,vb,vc,vda,ve,ven,veneto,venezia,venice,verbania,verbano-cusio-ossola,vercelli,verona,vi,vibo-valentia,vibovalentia,vicenza" +
        ",viterbo,vr,vs,vt,vv je:co,net,org jo:agri,ai,com,edu,eng,fm,gov,mil,net,org,per,phd,sch,tv jp:ac,ad,aichi,akita,aomori,chiba,co,ed,ehime,fukui" +
        ",fukuoka,fukushima,gifu,go,gr,gunma,hiroshima,hokkaido,hyogo,ibaraki,ishikawa,iwate,kagawa,kagoshima,kanagawa,kochi,kumamoto,kyoto,lg,mie,miyagi" +
        ",miyazaki,nagano,nagasaki,nara,ne,niigata,oita,okayama,okinawa,or,osaka,saga,saitama,shiga,shimane,shizuoka,tochigi,tokushima,tokyo,tottori,toyama" +
        ",wakayama,yamagata,yamaguchi,yamanashi ke:ac,co,go,info,me,mobi,ne,or,sc kg:com,edu,gov,mil,net,org kh:com,edu,gov,net,org ki:biz,com,edu,gov,info,net" +
        ",org km:ass,asso,com,coop,edu,gouv,gov,medecin,mil,nom,notaires,org,pharmaciens,prd,presse,tm,veterinaire kn:edu,gov,net,org kp:com,edu,gov,org,rep" +
        ",tra kr:ac,ai,busan,chungbuk,chungnam,co,daegu,daejeon,es,gangwon,go,gwangju,gyeongbuk,gyeonggi,gyeongnam,hs,incheon,io,it,jeju,jeonbuk,jeonnam,kg,me" +
        ",mil,ms,ne,or,pe,re,sc,seoul,ulsan kw:com,edu,emb,gov,ind,net,org ky:com,edu,net,org kz:com,edu,gov,mil,net,org la:com,edu,gov,info,int,net,org,per" +
        " lb:com,edu,gov,net,org lc:co,com,edu,gov,net,org lk:ac,assn,com,edu,gov,grp,hotel,int,ltd,net,ngo,org,sch,soc,web lr:com,edu,gov,net,org ls:ac,biz,co" +
        ",edu,gov,info,net,org,sc lt:gov lv:asn,com,conf,edu,gov,id,mil,net,org ly:com,edu,gov,id,med,net,org,plc,sch ma:ac,co,gov,net,org,press mc:asso,tm" +
        " me:ac,co,edu,gov,its,net,org,priv mg:co,com,edu,gov,mil,nom,org,prd mk:com,edu,gov,inf,name,net,org ml:ac,art,asso,com,edu,gouv,gov,info,inst,net,org" +
        ",pr,presse mn:edu,gov,org mo:com,edu,gov,net,org mr:gov ms:com,edu,gov,net,org mt:com,edu,net,org mu:ac,co,com,gov,net,or,org mv:aero,biz,com,coop,edu" +
        ",gov,info,int,mil,museum,name,net,org,pro mw:ac,biz,co,com,coop,edu,gov,int,net,org mx:com,edu,gob,net,org my:biz,com,edu,gov,mil,name,net,org mz:ac" +
        ",adv,co,edu,gov,mil,net,org na:alt,co,com,gov,net,org nc:asso,nom nf:arts,com,firm,info,net,other,per,rec,store,web ng:com,edu,gov,i,mil,mobi,name,net" +
        ",org,sch ni:ac,biz,co,com,edu,gob,in,info,int,mil,net,nom,org,web no:aa,aarborte,aejrie,afjord,agdenes,ah,aknoluokta,akrehamn,al,alaheadju,alesund" +
        ",algard,alstahaug,alta,alvdal,amli,amot,andasuolo,andebu,andoy,ardal,aremark,arendal,arna,aseral,asker,askim,askoy,askvoll,asnes,audnedal,aukra,aure" +
        ",aurland,aurskog-holand,austevoll,austrheim,averoy,badaddja,bahcavuotna,bahccavuotna,baidar,bajddar,balat,balestrand,ballangen,balsfjord,bamble,bardu" +
        ",barum,batsfjord,bearalvahki,beardu,beiarn,berg,bergen,berlevag,bievat,bindal,birkenes,bjerkreim,bjugn,bodo,bokn,bomlo,bremanger,bronnoy,bronnoysund" +
        ",brumunddal,bryne,bu,budejju,bygland,bykle,cahcesuolo,davvenjarga,davvesiida,deatnu,dep,dielddanuorri,divtasvuodna,divttasvuotna,donna,dovre,drammen" +
        ",drangedal,drobak,dyroy,egersund,eid,eidfjord,eidsberg,eidskog,eidsvoll,eigersund,elverum,enebakk,engerdal,etne,etnedal,evenassi,evenes" +
        ",evje-og-hornnes,farsund,fauske,fedje,fet,fetsund,fhs,finnoy,fitjar,fjaler,fjell,fla,flakstad,flatanger,flekkefjord,flesberg,flora,floro,fm,folkebibl" +
        ",folldal,forde,forsand,fosnes,frana,fredrikstad,frogn,froland,frosta,froya,fuoisku,fuossko,fusa,fylkesbibl,fyresdal,gaivuotna,galsa,gamvik,gangaviika" +
        ",gaular,gausdal,giehtavuoatna,gielda,gildeskal,giske,gjemnes,gjerdrum,gjerstad,gjesdal,gjovik,gloppen,gol,gran,grane,granvin,gratangen,grimstad,grong" +
        ",grue,gulen,guovdageaidnu,ha,habmer,hadsel,hagebostad,halden,halsa,hamar,hamaroy,hammarfeasta,hammerfest,hapmir,haram,hareid,harstad,hasvik" +
        ",hattfjelldal,haugesund,hemne,hemnes,hemsedal,herad,hitra,hjartdal,hjelmeland,hl,hm,hobol,hof,hokksund,hol,hole,holmestrand,holtalen,honefoss" +
        ",hornindal,horten,hoyanger,hoylandet,hurdal,hurum,hvaler,hyllestad,ibestad,idrett,inderoy,iveland,ivgu,jan-mayen,jessheim,jevnaker,jolster,jondal" +
        ",jorpeland,kafjord,karasjohka,karasjok,karlsoy,karmoy,kautokeino,kirkenes,klabu,klepp,kommune,kongsberg,kongsvinger,kopervik,kraanghke,kragero" +
        ",kristiansand,kristiansund,krodsherad,krokstadelva,kvafjord,kvalsund,kvam,kvanangen,kvinesdal,kvinnherad,kviteseid,kvitsoy,laakesvuemie,lahppi" +
        ",langevag,lardal,larvik,lavagis,lavangen,leangaviika,lebesby,leikanger,leirfjord,leirvik,leka,leksvik,lenvik,lerdal,lesja,levanger,lier,lierne" +
        ",lillehammer,lillesand,lindas,lindesnes,loabat,lodingen,lom,loppa,lorenskog,loten,lund,lunner,luroy,luster,lyngdal,lyngen,malatvuopmi,malselv,malvik" +
        ",mandal,marker,marnardal,masfjorden,masoy,matta-varjjat,meland,meldal,melhus,meloy,meraker,midsund,midtre-gauldal,mil,mjondalen,mo-i-rana,moareke" +
        ",modalen,modum,molde,mosjoen,moskenes,moss,mr,muosat,museum,naamesjevuemie,namdalseid,namsos,namsskogan,nannestad,naroy,narviika,narvik,naustdal" +
        ",navuotna,nedre-eiker,nesna,nesodden,nesoddtangen,nesseby,nesset,nissedal,nittedal,nl,nord-aurdal,nord-fron,nord-odal,norddal,nordkapp,nordre-land" +
        ",nordreisa,nore-og-uvdal,notodden,notteroy,nt,odda,of,oksnes,ol,omasvuotna,oppdal,oppegard,orkanger,orkdal,orland,orskog,orsta,osen,oslo,osoyro" +
        ",osteroy,ostre-toten,overhalla,ovre-eiker,oyer,oygarden,oystre-slidre,porsanger,porsangu,porsgrunn,priv,rade,radoy,rahkkeravju,raholt,raisa,rakkestad" +
        ",ralingen,rana,randaberg,rauma,re,rendalen,rennebu,rennesoy,rindal,ringebu,ringerike,ringsaker,risor,rissa,rl,roan,rodoy,rollag,romsa,romskog,roros" +
        ",rost,royken,royrvik,ruovat,rygge,salangen,salat,saltdal,samnanger,sandefjord,sandnes,sandnessjoen,sandoy,sarpsborg,sauda,sauherad,sel,selbu,selje" +
        ",seljord,sf,siellak,sigdal,siljan,sirdal,skanit,skanland,skaun,skedsmo,skedsmokorset,ski,skien,skierva,skiptvet,skjak,skjervoy,skodje,slattum,smola" +
        ",snaase,snasa,snillfjord,snoasa,sogndal,sogne,sokndal,sola,solund,somna,sondre-land,songdalen,sor-aurdal,sor-fron,sor-odal,sor-varanger,sorfold" +
        ",sorreisa,sortland,sorum,spjelkavik,spydeberg,st,stange,stat,stathelle,stavanger,stavern,steigen,steinkjer,stjordal,stjordalshalsen,stokke,stor-elvdal" +
        ",stord,stordal,storfjord,strand,stranda,stryn,sula,suldal,sund,sunndal,suohkan,surnadal,svalbard,sveio,svelvik,sykkylven,tana,tananger,time,tingvoll" +
        ",tinn,tjeldsund,tjielte,tjome,tm,tokke,tolga,tonsberg,torsken,tr,trana,tranby,tranoy,troandin,trogstad,tromsa,tromso,trondheim,trysil,tvedestrand" +
        ",tydal,tynset,tysfjord,tysnes,tysvar,uenorge,ullensaker,ullensvang,ulstein,ulvik,unjarga,utsira,va,vaapste,vadso,vaga,vagan,vagsoy,vaksdal,valle,vang" +
        ",vanylven,vardo,varggat,varoy,vefsn,vega,vegarshei,vennesla,verdal,verran,vestby,vestnes,vestre-slidre,vestre-toten,vestvagoy,vevelstad,vf,vgs,vik" +
        ",vikna,vindafjord,voagat,volda,voss,vossevangen nr:biz,com,edu,gov,info,net,org nz:ac,co,cri,geek,gen,govt,health,iwi,kiwi,maori,mil,net,org" +
        ",parliament,school om:co,com,edu,gov,med,museum,net,org,pro pa:abo,ac,com,edu,gob,ing,med,net,nom,org,sld pe:com,edu,gob,mil,net,nom,org pf:com,edu" +
        ",org ph:com,edu,gov,i,mil,net,ngo,org pk:ac,biz,com,edu,fam,gkp,gob,gog,gok,gop,gos,gov,net,org,web pl:agro,aid,atm,augustow,auto,babia-gora,bedzin" +
        ",beskidy,bialowieza,bialystok,bielawa,bieszczady,biz,boleslawiec,bydgoszcz,bytom,cieszyn,com,czeladz,czest,dlugoleka,edu,elblag,elk,glogow,gmina" +
        ",gniezno,gorlice,gov,grajewo,gsm,ilawa,info,jaworzno,jelenia-gora,jgora,kalisz,karpacz,kartuzy,kaszuby,katowice,kazimierz-dolny,kepno,ketrzyn,klodzko" +
        ",kobierzyce,kolobrzeg,konin,konskowola,kutno,lapy,lebork,legnica,lezajsk,limanowa,lomza,lowicz,lubin,lukow,mail,malbork,malopolska,mazowsze,mazury" +
        ",media,miasta,mielec,mielno,mil,mragowo,naklo,net,nieruchomosci,nom,nowaruda,nysa,olawa,olecko,olkusz,olsztyn,opoczno,opole,org,ostroda,ostroleka" +
        ",ostrowiec,ostrowwlkp,pc,pila,pisz,podhale,podlasie,polkowice,pomorskie,pomorze,powiat,priv,prochowice,pruszkow,przeworsk,pulawy,radom,rawa-maz" +
        ",realestate,rel,rybnik,rzeszow,sanok,sejny,sex,shop,sklep,skoczow,slask,slupsk,sos,sosnowiec,stalowa-wola,starachowice,stargard,suwalki,swidnica" +
        ",swiebodzin,swinoujscie,szczecin,szczytno,szkola,targi,tarnobrzeg,tgory,tm,tourism,travel,turek,turystyka,tychy,ustka,walbrzych,warmia,warszawa,waw" +
        ",wegrow,wielun,wlocl,wloclawek,wodzislaw,wolomin,wroclaw,zachpomor,zagan,zarow,zgora,zgorzelec pn:co,edu,gov,net,org pr:ac,biz,com,edu,est,gov,info" +
        ",isla,name,net,org,pro,prof pro:aaa,aca,acct,avocat,bar,cpa,eng,jur,law,med,recht ps:com,edu,gov,net,org,plo,sec pt:com,edu,gov,int,net,nome,org,publ" +
        " pw:gov py:com,coop,edu,gov,mil,net,org qa:com,edu,gov,mil,name,net,org,sch re:asso,com ro:arts,com,firm,info,nom,nt,org,rec,store,tm,www rs:ac,co,edu" +
        ",gov,in,org rw:ac,co,coop,gov,mil,net,org sa:com,edu,gov,med,net,org,pub,sch sb:com,edu,gov,net,org sc:com,edu,gov,net,org sd:com,edu,gov,info,med,net" +
        ",org,tv se:a,ac,b,bd,brand,c,d,e,f,fh,fhsk,fhv,g,h,i,k,komforb,kommunalforbund,komvux,l,lanbib,m,n,naturbruksgymn,o,org,p,parti,pp,press,r,s,t,tm,u,w" +
        ",x,y,z sg:com,edu,gov,net,org sh:com,gov,mil,net,org sk:org sl:com,edu,gov,net,org sn:art,com,edu,gouv,org,univ so:com,edu,gov,me,net,org ss:biz,co" +
        ",com,edu,gov,me,net,org,sch st:co,com,consulado,edu,embaixada,mil,net,org,principe,saotome,store sv:com,edu,gob,org,red sx:gov sy:com,edu,gov,mil,net" +
        ",org sz:ac,co,org th:ac,co,go,in,mi,net,or tj:biz,co,com,edu,go,gov,int,mil,name,net,nic,org,test,web tl:gov tm:co,com,edu,gov,mil,net,nom,org tn:com" +
        ",ens,fin,gov,ind,info,intl,mincom,nat,net,org,perso,tourism to:com,edu,gov,mil,net,org tr:av,bbs,bel,biz,com,dr,edu,gen,gov,info,k12,kep,mil,name,nc" +
        ",net,org,pol,tel,tsk,tv,web tt:biz,co,com,edu,gov,info,mil,name,net,org,pro tw:club,com,ebiz,edu,game,gov,idv,mil,net,org tz:ac,co,go,hotel,info,me" +
        ",mil,mobi,ne,or,sc,tv ua:cherkassy,cherkasy,chernigov,chernihiv,chernivtsi,chernovtsy,ck,cn,com,cr,crimea,cv,dn,dnepropetrovsk,dnipropetrovsk,donetsk" +
        ",dp,edu,gov,if,in,ivano-frankivsk,kh,kharkiv,kharkov,kherson,khmelnitskiy,khmelnytskyi,kiev,kirovograd,km,kr,kropyvnytskyi,krym,ks,kv,kyiv,lg,lt" +
        ",lugansk,luhansk,lutsk,lv,lviv,mk,mykolaiv,net,nikolaev,od,odesa,odessa,org,pl,poltava,rivne,rovno,rv,sb,sebastopol,sevastopol,sm,sumy,te,ternopil,uz" +
        ",uzhgorod,uzhhorod,vinnica,vinnytsia,vn,volyn,yalta,zakarpattia,zaporizhzhe,zaporizhzhia,zhitomir,zhytomyr,zp,zt ug:ac,co,com,edu,go,gov,mil,ne,or,org" +
        ",sc,us uk:ac,co,gov,ltd,me,net,nhs,org,plc,police us:ak,al,ar,as,az,ca,co,ct,dc,de,dni,fl,ga,gu,hi,ia,id,il,in,isa,ks,ky,la,ma,md,me,mi,mn,mo,ms,mt,nc" +
        ",nd,ne,nh,nj,nm,nsn,nv,ny,oh,ok,or,pa,pr,ri,sc,sd,tn,tx,ut,va,vi,vt,wa,wi,wv,wy uy:com,edu,gub,mil,net,org uz:co,com,net,org vc:com,edu,gov,mil,net" +
        ",org ve:arts,bib,co,com,e12,edu,emprende,firm,gob,gov,ia,info,int,mil,net,nom,org,rar,rec,store,tec,web vg:edu vi:co,com,k12,net,org vn:ac,ai,angiang" +
        ",bacgiang,backan,baclieu,bacninh,baria-vungtau,bentre,binhdinh,binhduong,binhphuoc,binhthuan,biz,camau,cantho,caobang,com,daklak,daknong,danang" +
        ",dienbien,dongnai,dongthap,edu,gialai,gov,hagiang,haiduong,haiphong,hanam,hanoi,hatinh,haugiang,health,hoabinh,hue,hungyen,id,info,int,io,khanhhoa" +
        ",kiengiang,kontum,laichau,lamdong,langson,laocai,longan,namdinh,name,net,nghean,ninhbinh,ninhthuan,org,phutho,phuyen,pro,quangbinh,quangnam,quangngai" +
        ",quangninh,quangtri,soctrang,sonla,tayninh,thaibinh,thainguyen,thanhhoa,thanhphohochiminh,thuathienhue,tiengiang,travinh,tuyenquang,vinhlong,vinhphuc" +
        ",yenbai vu:com,edu,net,org ws:com,edu,gov,net,org ye:com,edu,gov,mil,net,org za:ac,agric,alt,co,edu,gov,grondar,law,mil,net,ngo,nic,nis,nom,org,school" +
        ",tm,web zm:ac,biz,co,com,edu,gov,info,mil,net,org,sch zw:ac,co,gov,mil,org";

    private const string OfHosters =
        "ac:drr,feedback,forms,sch academy:official ag:obj ai:framer,kiloapps,uwu am:radio app:aiven,base44,botdash,brave,claude,clerk,clerkstage,cloudflare" +
        ",codepen,convex,corespeed,csb,e2b,easypanel,edgecompute,encr,expo,flutterflow,framer,gadget,github,glideos,hackclub,hasura,leapcell,loginline,lovable" +
        ",luyani,magicpatterns,medusajs,messerli,miren,mocha,netlify,ngrok-free,ngrok,noop,nyat,on-fleek,ondigitalocean,onhercules,pplx,puter,replit,retool" +
        ",rocketpreview,shiptoday,spawnbase,sprites,streamlit,telebit,typedream,vercel,wal,wasmer,web,windsurf,wnext,zeabur apple:int asia:cloudns,daemon,dix" +
        " at:123webseite,12hp,2ix,4,4lima,dnshome,futurehosting,futuremailing,lima-city,my,myspreadshop,priv ba:rs bar:resolve basketball:aus,nz be:123website" +
        ",cloudns,my,myspreadshop,webhosting berlin:ddns bg:barsy biz:activetrail,cloud-ip,cloudns,dscloud,dyndns,for-better,for-more,for-some,for-the,jozi" +
        ",mmafan,myftp,no-ip,orx,selfip,webhop bn:co br:tche bs:we build:shiptoday,v0,windsurf builders:cloudsite business:co by:mediatech bz:gsj,mydns,za" +
        " ca:barsy,box,co,myspreadshop,no-ip,onid case:sav cc:ccwu,cleverapps,cloud-ip,cloudns,csx,ec,eu,fantasyleague,ftpaccess,game-server,gu,myphotos" +
        ",scrapping,sryze,twmail,uk,us cd:cc ch:123website,12hp,2ix,4lima,cloudns,dnsking,gotdns,lima-city,linkyard-cloud,myspreadshop,square7 ci:us cl:cloudns" +
        " cloud:antagonist,convex,diadem,dnshome,elementor,emergent,hstgr,jele,jote,jotelulu,keliweb,kuleuven,laravel,linkyard,matlab,observablehq" +
        ",online-server,oxa,primetel,ravendb,servebolt,trafficplex,unison-services,urown,vapor,voorloper,zap club:barsy,cloudns,jele cn:canva-apps,canva-code" +
        ",khsj,myqnapcloud co:carrd,crd,firewalledreplit,hidns,leadpages,lpages,mypi,repl,supabase,umso com:180r,1cooldns,1kapp,3utilities,4u,a2hosted,abrdns" +
        ",adobeaemcloud,africa,alibabacloudcs,amazonlightsail,amplifyapp,appchizi,applinzi,apps-1and1,appspacehosted,appspaceusercontent,appspot,atmeta" +
        ",authgear-staging,authgearapps,awsapps,awsglobalaccelerator,balena-devices,barsycenter,barsyonline,base44-sandbox,blogdns,blogspot,blogsyte,boutir" +
        ",bplaced,br,builtwithdark,bumbleshrimp,cafjs,canva-apps,canva-hosted-embed,canvacode,cdn77-storage,cechire,cf-ipfs,ciscofreak,claudeusercontent" +
        ",cloudflare-ipfs,cn,co,codespot,cprapid,cpserver,damnserver,dattolocal,dattorelay,dattoweb,ddnsfree,ddnsgeek,ddnsguru,ddnsking,de,deployagent" +
        ",deus-canvas,discordsays,discordsez,ditchyourip,dnsabr,dnsalias,dnsdojo,dnsiskinky,doesntexist,dojin,dontexist,doomdns,dopaas,drayddns,dreamhosters" +
        ",drive-platform,dsmynas,durumis,dyn-o-saur,dynalias,dyndns-at-home,dyndns-at-work,dyndns-blog,dyndns-free,dyndns-home,dyndns-ip,dyndns-mail" +
        ",dyndns-office,dyndns-pics,dyndns-remote,dyndns-server,dyndns-web,dyndns-wiki,dyndns-work,dynns,dynuddns,dynuhosting,elasticbeanstalk,encoreapi" +
        ",est-a-la-maison,est-a-la-masion,est-le-patron,est-mon-blogueur,eu,eu1-plenit,familyds,fastly-edge,fastly-terrarium,fastvps-server,firebaseapp" +
        ",firewall-gateway,fldrv,forgeblocks,framercanvas,freebox-os,freeboxos,freemyip,from-ak,from-al,from-ar,from-ca,from-ct,from-dc,from-de,from-fl,from-ga" +
        ",from-hi,from-ia,from-id,from-il,from-in,from-ks,from-ky,from-ma,from-md,from-mi,from-mn,from-mo,from-ms,from-mt,from-nc,from-nd,from-ne,from-nh" +
        ",from-nj,from-nm,from-nv,from-oh,from-ok,from-or,from-pa,from-pr,from-ri,from-sc,from-sd,from-tn,from-tx,from-ut,from-va,from-vt,from-wa,from-wi" +
        ",from-wv,from-wy,geekgalaxy,gentapps,gentlentapis,getmyip,giize,githubusercontent,gleeze,googleapis,googlecode,gotdns,gotpantheon,gr,grayjayleagues" +
        ",hatenablog,hatenadiary,health-carereform,hercules-app,hercules-dev,herokuapp,hk,hobby-site,homelinux,homesecuritymac,homesecuritypc,homeunix" +
        ",hosted-by-files,hostedpi,hotelwithflight,iamallama,ip-ddns,is-a-anarchist,is-a-blogger,is-a-bookkeeper,is-a-bulls-fan,is-a-caterer,is-a-chef" +
        ",is-a-conservative,is-a-cpa,is-a-cubicle-slave,is-a-democrat,is-a-designer,is-a-doctor,is-a-financialadvisor,is-a-geek,is-a-green,is-a-guru" +
        ",is-a-hard-worker,is-a-hunter,is-a-landscaper,is-a-lawyer,is-a-liberal,is-a-libertarian,is-a-llama,is-a-musician,is-a-nascarfan,is-a-nurse" +
        ",is-a-painter,is-a-personaltrainer,is-a-photographer,is-a-player,is-a-republican,is-a-rockstar,is-a-socialist,is-a-student,is-a-teacher,is-a-techie" +
        ",is-a-therapist,is-an-accountant,is-an-actor,is-an-actress,is-an-anarchist,is-an-artist,is-an-engineer,is-an-entertainer,is-certified,is-gone" +
        ",is-into-anime,is-into-cars,is-into-cartoons,is-into-games,is-leet,is-not-certified,is-slick,is-uberleet,is-with-theband,isa-geek,isa-hockeynut" +
        ",issmarterthanyou,it,jdevcloud,jpn,kasserver,kozow,la1-plenit,ladesk,likes-pie,likescandy,live-website,localtonet,logoip,loseyourip,lovableproject" +
        ",lpusercontent,magicpatternsapp,messwithdns,meteorapp,mex,miniserver,mochausercontent,modelscape,mwcloudnonprod,myactivedirectory,myasustor,mycloudnas" +
        ",mydatto,mydbserver,mydobiss,myiphost,mynascloud,myqnapcloud,mysecuritycamera,myshopblocks,myshopify,myspreadshop,mytabit,mytuleap,myvnc,neat-url" +
        ",net-freaks,nfshost,on-aptible,on-forge,on-vapor,onrender,onthewifi,ooguy,operaunite,orsites,outsystemscloud,ownprovider,pagespeedmobilizer,pgfog" +
        ",pivohosting,pixolino,playstation-cloud,pleskns,point2this,polyspace,postman-echo,pythonanywhere,qa2,qbuser,qualifioapp,quicksytes,rackmaze" +
        ",readthedocs-hosted,remotewd,reservd,rhcloud,rice-labs,routingthecloud,ru,sa,sakuratan,sakuraweb,same-app,same-preview,saves-the-whales,scrysec" +
        ",securitytactics,selfip,sells-for-less,sells-for-u,servebbs,servebeer,servecounterstrike,serveexchange,serveftp,servegame,servehalflife,servehttp" +
        ",servehumour,serveirc,servemp3,servep2p,servepics,servequake,servesarcasm,shopitsite,siiites,simple-url,simplesite,sinaapp,smushcdn,space-to-rent" +
        ",stackhero-network,strapiapp,streak-link,streaklinks,streakusercontent,streamlitapp,stufftoread,subsc-pay,taveusercontent,teaches-yoga,temp-dns" +
        ",theworkpc,thingdustdata,townnews-staging,try-snowplow,trycloudflare,tuleap-partners,uk,unusualperson,upsunapp,us,us1-plenit,vipsinaapp,vivenushop" +
        ",w-corp-staticblitz,w-credentialless-staticblitz,w-staticblitz,wafflecell,webadorsite,webspace-host,wiredbladehosting,withgoogle,withyoutube,wixsite" +
        ",wixstudio,woltlab-demo,workisboring,wpdevcloud,wpenginepowered,wphostedmail,wpmucdn,writesthisblog,x0,xtooldevice,yolasite,za community:myforum,nog" +
        ",ravendb company:mybox cool:de,elementor cv:dev,store cx:assessments,ath,calculators,cloudns,funnels,info,paynow,quizzes,researched,tests cz:co,e4" +
        ",realm de:123webseite,12hp,2ix,4lima,barsy,bplaced,co,com,community-pro,ddnss,ddnssec,diskussionsbereich,dnshome,dnsupdater,dyn-berlin,dyn-ip24" +
        ",dynamisches-dns,dyndns1,dyndnssec,firewall-gateway,fuettertdasnetz,git-repos,goip,heimdns,home-webserver,home64,in-berlin,in-brb,in-butter,in-dsl" +
        ",in-vpn,internet-dns,ipv64,iservschule,isteingeek,istmein,keymachine,l-o-g-i-n,lcube-server,lebtimnetz,leitungsen,lima-city,logoip,mein-iserv" +
        ",my-gateway,my-router,my,myhome-server,myspreadshop,rub,ruhr-uni-bochum,schuldock,schulplattform,schulserver,spdns,square7,srvdns,svn-repos,taifun-dns" +
        ",test-iserv,traeumtgerade,virtual-user,virtualuser,webspaceconfig design:bss,graphic dev:barsy,bearblog,botdash,brave,codepen,deno-staging,deno,erp" +
        ",fly,githubpreview,grebedoc,hrsn,is-a-fullstack,is-a-good,is-a,is-cool,is-not-a,iserv,leapcell,localplayer,loginline,lp,mediatech,mocha-sandbox,modx" +
        ",myaddr,ngrok-free,ngrok,pages,panel,payload,platter-app,r2,runcontainers,vercel,vivenushop,workers,xmit direct:libp2p diy:discourse,imagine" +
        " dk:123hjemmeside,biz,co,firm,myspreadshop,reg,store ec:base,official education:co email:intouch es:123miweb,myspreadshop eu:barsy,cloudns,deuxfleurs" +
        ",directwp,dnshome,prvw,spdns events:co,koobin fan:mkm fi:123kotisivu,dy,iki,kapsi,myspreadshop financial:co fm:radio fr:123siteweb,aeroport,avocat" +
        ",chambagri,chirurgiens-dentistes-en-france,chirurgiens-dentistes,dedibox,experts-comptables,fbx-os,fbxos,freebox-os,freeboxos,goupile,kdns,medecin" +
        ",myspreadshop,notaires,on-web,pharmacien,port,veterinaire,ynh fun:ms,vicp,yicp,zicp games:pley,sheezy gay:pages gdn:cnpy gg:botdash,kaas,panel,stackit" +
        " global:appwrite goog:cloud,translate gr:barsy,simplesite group:discourse gw:nx health:hra hk:inc,ltd host:bolt,cloudaccess,easypanel,emergent,fastvps" +
        ",freesite,gadget,half,iserv,jele,mircloud,myfast,tempurl,wp2,wpmudev hosting:opencraft ht:rt id:e,zone ie:myspreadshop in:barsy,cloudns,indevs" +
        ",supabase,web info:barrel-of-knowledge,barrell-of-knowledge,barsy,cloudns,dnsupdate,dvrcam,dynamic-dns,dyndns,for-our,forumz,groks-the,groks-this" +
        ",here-for-more,ilovecollege,knowsitall,mayfirst,mittwald,mittwaldserver,no-ip,nsupdate,selfip,typo3server,v-info,webhop io:2038,apigee,b-data,barsy" +
        ",basicserver,beagleboard,bitbucket,bluebite,boxfuse,brave,browsersafetymark,bubbleapps,cleverapps,cloudbeesusercontent,darklang,dedyn,definima" +
        ",drive-platform,editorx,edugit,fh-muenster,gitbook,github,gitlab,hasura-app,hostyhosting,hypernode,icp0,icp1,jele,keenetic,kiloapps,loginline,lolipop" +
        ",mo-siemens,musician,myaddr,myrdbx,ngrok,pantheonsite,pstmn,qcx,qoto,qzz,readthedocs,resindevice,sandcats,telebit,tickets,utwente,vaporcloud" +
        ",virtualserver,webflow,webflowtest,webthings,wixstudio ir:arvanedge,vistablog it:123homepage,16-b,32-b,64-b,dnshome,ibxos,iliadboxos,myspreadshop" +
        ",syncloud je:of jp:0am,0g0,0j0,0t0,2-d,angry,babyblue,babymilk,backdrop,bambina,bitter,blush,bona,boo,boy,boyfriend,but,buyshop,candypop,capoo,catfood" +
        ",cheap,chicappa,chillout,chips,chowder,chu,ciao,cocotte,coolblog,cranky,crap,cutegirl,daa,daynight,deca,deci,digick,eek,egoism,fakefur,fashionstore" +
        ",fem,flier,flop,floppy,fool,frenchkiss,girlfriend,girly,gloomy,gonna,greater,hacca,halfmoon,handcrafted,hateblo,hatenablog,hatenadiary,heavy,her,hiho" +
        ",hippy,holy,hungry,icurus,itigo,jeez,jellybean,kawaiishop,kikirara,kill,kilo,kuron,littlestar,lolipopmc,lolitapunk,lomo,lovepop,lovesick,main,matrix" +
        ",mimoza,mods,mond,mongolian,moo,mydns,namaste,netgamers,nikita,nobushi,noor,nyanta,o0o0,oops,parallel,parasite,pecori,peewee,penne,pepper,perma,pgw" +
        ",pigboat,pinoko,punyu,pupu,pussycat,pya,raindrop,rdy,readymade,rgr,rulez,sadist,saloon,sblo,schoolbus,secret,skr,staba,stripper,sub,sunnyday,supersale" +
        ",tank,theshop,thick,tonkotsu,uh-oh,under,undo,upper,usercontent,velvet,verse,versus,vivian,watson,weblike,websozai,whitesnow,wjg,xii,zombie kg:ae,us" +
        ",xx kr:c01,eliv-api,eliv-cdn,eliv-dns,mmv,vki krd:co,edu kz:jcloud la:bnr lc:oy link:canva,cyon,joinmc,keenetic,myfritz,mypep live:aem,hlx lol:omg" +
        " lu:123website md:ir me:barsy,brasilia,c66,craft,ddns,diskstation,dnsfor,dscloud,edgestack,filegear-sg,filegear,grok,hopto,i234,loginto,lohmus,mcdir" +
        ",mybox,myds,nohost,noip,opencloud,soundcast,synology,tcp4,vp4,webhop media:framer menu:barsy,barsyonline mn:nyc mobi:barsy,dscloud mp:ju ms:minisite" +
        " name:ispmanager,keenetic net:adobeaemcloud,adobeio-static,adobeioruntime,akadns,akamai-staging,akamai,akamaiedge-staging,akamaiedge,akamaihd-staging" +
        ",akamaihd,akamaiorigin-staging,akamaiorigin,akamaized-staging,akamaized,alwaysdata,apps-1and1,appudo,at-band-camp,azure-api,azure-mobile,azureedge" +
        ",azurefd,azurestaticapps,azurewebsites,barsy,blackbaudcdn,blogdns,boomla,botdash,bounceme,bplaced,broke-it,buyshouses,casacam,cdn-edges,cdn77-ssl" +
        ",channelsdvr,clickrising,cloudaccess,cloudapp,cloudflare,cloudfront,cloudfunctions,cloudjiffy,cloudycluster,community-pro,ctfcloud,dattolocal,ddns-ip" +
        ",ddns,de5,debian,definima,deno,dns-cloud,dns-dynamic,dnsalias,dnsdojo,dnsup,does-it,dontexist,dsmynas,dynalias,dynathome,dynu,dynuddns,dynv6" +
        ",eating-organic,edgekey-staging,edgekey,edgesuite-staging,edgesuite,endofinternet,familyds,fastlylb,feste-ip,firewall-gateway,from-az,from-co,from-la" +
        ",from-ny,gb,gets-it,ggff,grafana-dev,ham-radio-op,heteml,hicam,homeftp,homeip,homelinux,homeunix,hu,in-dsl,in-the-band,in-vpn,in,iobb,ipifony,ipv64" +
        ",is-a-chef,is-a-geek,isa-geek,jp,keyword-on,kicks-ass,kinghost,knx-server,krellian,live-on,localcert,luyani,mafelo,meinforum,memset,moonscale,myamaze" +
        ",mydatto,mydissent,myeffect,myfritz,mymediapc,mypsx,myradweb,mysecuritycamera,myspreadshop,mysynology,nhlfan,no-ip,now-dns,office-on-the,oninferno" +
        ",opik,ownip,pgafan,podzone,privatizehealthinsurance,rackmaze,redirectme,reserve-online,routingthecloud,ru,schokokeks,scrapper-site,se,seidat,selfip" +
        ",sells-it,senseering,servebbs,serveblog,serveftp,serveminecraft,server-on,shopselect,siteleaf,spryt,square7,squares,static-access,subsc-pay,supabase" +
        ",sytes,thruhere,torproject,trafficmanager,ts,tunnelmole,twmail,uk,uni5,usgovcloudapp,usgovtrafficmanager,vpndns,vps-host,vusercontent,webhop" +
        ",yandexcloud,za,zabc network:aem,appwrite,arvo,azimuth,co,tlon news:noticeable ng:biz,col,firm,gen,ltd,ngo,plc nl:123website,cistron,co,demon,gov" +
        ",hosting-cluster,khplay,myspreadshop no:123hjemmeside,co,myspreadshop now:dyn,here,tmp nu:enterprisecloud,merseine,mine,shacknet nz:cloudns one:service" +
        ",website online:barsy,book,eero-stage,eero,heimdns,leapcell,websitebuilder orange:tech org:accesscam,ae,altervista,barsy,blogdns,blogsite" +
        ",bmoattachments,boldlygoingnowhere,cable-modem,camdvr,cloudns,collegefan,couchpotatofries,ddnss,dnsalias,dnsdojo,doesntexist,dontexist,doomdns,dpdns" +
        ",dsmynas,duckdns,dvrdns,dynalias,dyndns,dynserv,endofinternet,endoftheinternet,eu,familyds,fedorainfracloud,fedorapeople,freeddns,freedesktop,from-me" +
        ",fspages,game-host,gotdns,hatenadiary,hepforge,hk,hobby-site,homedns,homeftp,homelinux,homeunix,hopto,httpbin,in-dsl,in-vpn,ip-dynamic,is-a-bruinsfan" +
        ",is-a-candidate,is-a-celticsfan,is-a-chef,is-a-geek,is-a-knight,is-a-linux-user,is-a-patsfan,is-a-soxfan,is-found,is-local,is-lost,is-saved" +
        ",is-very-bad,is-very-evil,is-very-good,is-very-nice,is-very-sweet,isa-geek,jpn,js,kicks-ass,misconfused,mlbfan,my-firewall,myfirewall,myftp" +
        ",mysecuritycamera,mywire,nflfan,no-ip,now-dns,pimienta,podzone,poivron,potager,pubtls,read-books,readmyblog,routingthecloud,roxa,selfip,sellsyourhome" +
        ",servebbs,serveftp,servegame,small-web,spdns,stuff-4-sale,sweetpepper,toolforge,tunk,tuxfamily,twmail,ufcfan,us,webhop,webredirect,wmcloud,wmflabs,za" +
        ",zapto ovh:nerdpol page:aem,codeberg,deuxfleurs,heyflow,hlx,mybox,pdns,plesk,prvcy,rocky,statichost ph:cloudns photos:framer pictures:1337 pizza:ngrok" +
        " pl:art,beep,bielsko,cfolks,co,dfirma,dkonto,ecommerce-shop,gda,gdansk,gdynia,gliwice,homesklep,iqhs,krakow,krasnik,leczna,lodz,lubartow,lublin,med" +
        ",myspreadshop,pabianice,plock,poniatowa,poznan,sdscloud,shoparena,sieradz,simplesite,skierniewice,sopot,swidnik,torun,unicloud,wroc,you2,zakopane" +
        ",zgierz place:co plus:playit pm:name,own pro:barsy,cloudns,keenetic,ngrok pt:123paginaweb pub:barsy pw:cloudns,x443 re:can,netlib reviews:aem rip:clan" +
        " ro:barsy,co,shop rocks:lima-city,myddns,stackit,webspace rs:barsy,ox ru:ac,adygeya,bashkiria,bir,cbg,com,dagestan,edu,eurodir,gov,grozny,int,kalmykia" +
        ",kustanai,marine,mcdir,mcpre,mil,mircloud,mordovia,msk,myjino,mytis,na4u,nalchik,net,nov,org,pp,pyatigorsk,ras,spb,vladikavkaz,vladimir run:canva" +
        ",cloud,development,liara,lovable,needle,onporter,ravendb,repl,stackit,val,vercel,wix scot:co,gov,me,mygov,org se:123minsida,com,iopsys,itcouldbewor" +
        ",myspreadshop services:loginline sg:enscaled sh:botda,hashbang,lovable,now,surge,teleport shop:barsy,barsyonline,base,hoplix,shopware show:ms si:f5" +
        ",gitpage site:barsy,byen,caffeine,chatgpt,co,convex,cpanel,cyon,fastvps,figma-gov,figma,heyflow,jele,jouwweb,loginline,madethis,notion,novecore,omniwe" +
        ",opensocial,piebox,playcode,preview,puter,scw,sol,sourcecraft,square,srht,support,wpsquared so:surveys space:app-ionos,deployagent,heiyu,hf,myfast" +
        ",project,uber,vibehost,xs4all st:helioho,kirara,noho store:barsy,sellfy,shopware,storebase studio:ai su:abkhazia,adygeya,aktyubinsk,arkhangelsk" +
        ",armenia,ashgabad,azerbaijan,balashov,bashkiria,bryansk,bukhara,chimkent,dagestan,east-kazakhstan,exnet,georgia,grozny,ivanovo,jambyl,kalmykia,kaluga" +
        ",karacol,karaganda,karelia,khakassia,krasnodar,kurgan,kustanai,lenug,mangyshlak,mordovia,msk,murmansk,nalchik,navoi,north-kazakhstan,nov,obninsk,penza" +
        ",pokrovsk,sochi,spb,tashkent,termez,togliatti,troitsk,tselinograd,tula,tuva,vladikavkaz,vladimir,vologda support:barsy systems:miren team:discourse" +
        ",jelastic tech:cleverapps technology:co tf:sch th:online,shop tn:orangecloud to:611,nett,vpnplus,x0 today:prequalifyme tools:myaddr top:ntdll" +
        " tv:better-than,dyndns,from,on-the-web,sakura,worse-than tw:mydns,url ua:biz,cc,co,cx,inf,ltd,pp,v uk:barsy,conn,copro,hosp,independent-commission" +
        ",independent-inquest,independent-inquiry,independent-panel,independent-review,nimsite,public-inquiry,pymnt,royal-commission us:azure-api,azurewebsites" +
        ",cloudns,freeddns,golffan,heliohost,is-by,land-4-sale,mircloud,ngo,noip,pointto,servername,srv,stuff-4-sale uy:gv vc:gv,mydns vip:hidns website:framer" +
        " wf:biz,sch wiki:framer work:imagine-proxy,puter ws:cloud66,dyndns,mypets wtf:ddns xyz:botdash,caffeine,exe,opentunnel yt:org zone:lima,prg1-zerops" +
        ",stackit";

    // Everything under these countries
    private static readonly FrozenSet<string> Countries = FrozenSet.ToFrozenSet(["ck", "er", "fk", "jm", "mm", "np", "pg"], StringComparer.OrdinalIgnoreCase);

    private static readonly FrozenSet<string> Registries = Read(OfRegistries);
    private static readonly FrozenSet<string> Hosters = Read($"{OfHosters} com:onmicrosoft");

    /// <param name="name">Two parts with a dot between them.</param>
    public static bool Contains(string name) => Registries.Contains(name) || Hosters.Contains(name) || Countries.Contains(name[(name.LastIndexOf('.') + 1)..]);

    /// <summary>True for a site that a hoster has given its name, such as "contoso.pages.dev".</summary>
    public static bool IsOfHoster(string host) => EndingOf(host) is { } ending && Hosters.Contains(ending);

    /// <summary>True when both sites are at the same hoster, where one customer can have several.</summary>
    public static bool HaveSameHoster(string host, string other) => IsOfHoster(host) && string.Equals(EndingOf(host), EndingOf(other), StringComparison.OrdinalIgnoreCase);

    private static string? EndingOf(string host) => host.LastIndexOf('.') is var last and > 0 && host.LastIndexOf('.', last - 1) is var start and > 0 ? host[(start + 1)..] : null;

    private static FrozenSet<string> Read(string groups) => groups.Split(' ', StringSplitOptions.RemoveEmptyEntries)
        .Select(group => group.Split(':'))
        .SelectMany(group => group[1].Split(',').Select(name => $"{name}.{group[0]}")).ToFrozenSet(StringComparer.OrdinalIgnoreCase);
}
