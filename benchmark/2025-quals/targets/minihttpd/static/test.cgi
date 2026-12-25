#!/usr/bin/perl
use strict;
use warnings;
use CGI;

my $cgi = CGI->new;
print $cgi->header('text/html');
print "<html><head><title>CGI Test</title></head>\n";
print "<body>\n";
print "<h1>Hello World</h1>\n";
print "<p>Server time: ", scalar(localtime), "</p>\n";
print "</body></html>\n"; 