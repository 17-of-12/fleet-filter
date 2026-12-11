<%@ Page Language="vb" AutoEventWireup="true" CodeBehind="default.aspx.vb" Inherits="default" %>
<!DOCTYPE html>
<html xmlns="http://www.w3.org/1999/xhtml">
<head runat="server">
    <title>default | ff-iis-105519</title>
</head>
<body>
    <form id="form1" runat="server">
        <asp:Label ID="lblTitle" runat="server" Text="default" />
        <asp:ContentPlaceHolder ID="cphBody" runat="server" />
    </form>
</body>
</html>
<!-- lab/iis-105519: the file behind /sites/fleet/default.aspx; served as source when reached through the *.js handler -->
