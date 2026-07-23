
# more README

How to update :

cd /local/acme_dl
 ./acme_dl_client smtps.uvsq.fr

How to automate :
 Use Makefile ( warning BSD stat is -f , not -c )
 make

- will download certs
- restart services

systemctl restart postfix
